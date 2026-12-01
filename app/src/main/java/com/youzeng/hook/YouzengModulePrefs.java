package com.youzeng.hook;

import android.app.Application;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Process;

import com.youzeng.YouzengModulePrefsStore;

import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XSharedPreferences;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 在目标进程读取本模块（com.youzeng）保存的 SharedPreferences，供 Hook 使用 mock 设备 did。
 * <p>
 * 读取顺序：
 * <ol>
 *   <li>ContentResolver 查询 {@link YouzengConfig#CONFIG_PROVIDER_AUTHORITY}（模块进程读自己的配置，权威来源）</li>
 *   <li>{@link XSharedPreferences} 与模块 prefs xml。多份文件取修改时间最新的一份，1001 也算用户显式设置</li>
 *   <li>目标进程内镜像 prefs（含模块 App 广播推送的 did）</li>
 *   <li>进程内内存缓存</li>
 *   <li>最后 {@link YouzengConfig#DEFAULT_MOCK_DEVICE_DID}。读取失败时不会把默认值写进镜像</li>
 * </ol>
 */
public final class YouzengModulePrefs {

    /** 与 {@code applicationId} 一致 */
    private static final String MODULE_PACKAGE = "com.youzeng";

    /**
     * 写在<strong>目标包</strong>私有目录下的 prefs 名，与模块 {@link YouzengConfig#MODULE_PREFS_NAME} 无关，避免混用。
     */
    private static final String TARGET_MIRROR_PREFS_NAME = "youzeng_hook_device_mirror";

    private static final String MIRROR_KEY_MOCK_DEVICE_DID = "mirror_mock_device_did";

    /** 与参考工程 Uri.parse("content://.../config") 一致 */
    private static final String CONFIG_URI = "content://" + YouzengConfig.CONFIG_PROVIDER_AUTHORITY + "/config";

    private static volatile String lastLoggedDid = "";
    private static volatile String lastLoggedSource = "";

    /** 任意一次从磁盘/Provider 成功解析到的非空 did；用于双通道均失败时的兜底（模块进程被杀、IPC 异常等） */
    private static volatile String memoryCachedDid = null;

    /**
     * Application 尚未就绪时无法写入目标 prefs，先暂存 did，待 {@link #tryFlushPendingMirrorDid()} 落盘。
     */
    private static volatile String pendingMirrorDid = null;

    private static volatile boolean didReceiverRegistered = false;
    private static volatile boolean xspDiagLogged = false;
    private static volatile boolean providerDiagLogged = false;

    private YouzengModulePrefs() {
    }

    /** 模块自身进程：把 prefs 打成 LSPosed / UNIX 可读取。 */
    public static void installForModuleProcess() {
        try {
            XSharedPreferences p = createPrefs();
            if (p != null) {
                invokeMakeWorldReadable(p);
                p.reload();
            }
            XposedBridge.log("[youzeng] module process prefs makeWorldReadable done");
        } catch (Throwable t) {
            XposedBridge.log("[youzeng] installForModuleProcess failed: " + t);
        }
    }

    /**
     * 目标进程：对齐微信插件，在 {@code Application.attach} 里用 attach 下来的 Context 读 did。
     * 此时 {@code currentApplication()} 往往还是 null，必须把 Context 传进 ContentProvider 查询。
     */
    public static void installForTargetProcess(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            XposedHelpers.findAndHookMethod(Application.class, "attach", Context.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Context context = (Context) param.args[0];
                    String did = getMockDeviceDid(context);
                    XposedBridge.log("[youzeng] DeviceName:" + did);
                    registerDidReceiverIfPossible(context);
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("[youzeng] hook Application.attach failed: " + t);
        }
    }

    /**
     * @return 非空字符串；未配置或读取失败时返回 {@link YouzengConfig#DEFAULT_MOCK_DEVICE_DID}
     */
    public static String getMockDeviceDid() {
        return getMockDeviceDid(null);
    }

    /**
     * @param context 目标进程 Context；微信插件在 {@code Application.attach} 里传入，可为 null
     */
    public static String getMockDeviceDid(Context context) {
        tryFlushPendingMirrorDid(context);
        String out = YouzengConfig.DEFAULT_MOCK_DEVICE_DID;
        String source = "default";
        try {
            String viaProvider = readDidViaContentProvider(context);
            if (viaProvider != null) {
                out = viaProvider;
                source = "provider";
                memoryCachedDid = viaProvider;
                persistMirrorDid(viaProvider, context);
            } else {
                String viaXsp = readDidFromXSharedPreferences();
                if (viaXsp != null) {
                    out = viaXsp;
                    source = "xsharedprefs";
                    memoryCachedDid = viaXsp;
                    persistMirrorDid(viaXsp, context);
                } else {
                    String fromMirror = readMirrorDid(context);
                    String cached = memoryCachedDid != null ? memoryCachedDid.trim() : null;
                    String chosen = YouzengModulePrefsStore.preferConfiguredDid(fromMirror, cached);
                    if (chosen != null) {
                        out = chosen;
                        source = chosen.equals(fromMirror) ? "target_mirror" : "memory_cache";
                        memoryCachedDid = chosen;
                        persistMirrorDid(chosen, context);
                    }
                }
            }
        } catch (Throwable t) {
            XposedBridge.log("[youzeng] YouzengModulePrefs.getMockDeviceDid failed: " + t);
            String fromMirror = readMirrorDid(context);
            String cached = memoryCachedDid != null ? memoryCachedDid.trim() : null;
            String chosen = YouzengModulePrefsStore.preferConfiguredDid(fromMirror, cached);
            if (chosen != null) {
                out = chosen;
                source = chosen.equals(fromMirror) ? "target_mirror_after_error" : "memory_cache_after_error";
                memoryCachedDid = chosen;
            }
        }
        if (!out.equals(lastLoggedDid) || !source.equals(lastLoggedSource)) {
            lastLoggedDid = out;
            lastLoggedSource = source;
            XposedBridge.log("[youzeng] mock_device_did(in hook)=" + out + " source=" + source);
        }
        return out;
    }

    private static void registerDidReceiverIfPossible() {
        registerDidReceiverIfPossible(null);
    }

    private static void registerDidReceiverIfPossible(Context context) {
        if (didReceiverRegistered) {
            return;
        }
        Context ctx = context != null ? context : currentApplicationContext();
        if (ctx == null) {
            return;
        }
        try {
            BroadcastReceiver receiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (intent == null) {
                        return;
                    }
                    String did = intent.getStringExtra(YouzengConfig.PREF_KEY_MOCK_DEVICE_DID);
                    if (did == null) {
                        return;
                    }
                    String t = did.trim();
                    if (t.isEmpty()) {
                        return;
                    }
                    memoryCachedDid = t;
                    persistMirrorDid(t, context);
                    lastLoggedDid = t;
                    lastLoggedSource = "broadcast";
                    XposedBridge.log("[youzeng] mock_device_did(in hook)=" + t + " source=broadcast");
                }
            };
            IntentFilter filter = new IntentFilter(YouzengConfig.ACTION_MOCK_DEVICE_DID);
            if (Build.VERSION.SDK_INT >= 33) {
                ctx.registerReceiver(
                        receiver,
                        filter,
                        YouzengConfig.PERMISSION_UPDATE_DID,
                        null,
                        Context.RECEIVER_EXPORTED);
            } else {
                ctx.registerReceiver(receiver, filter, YouzengConfig.PERMISSION_UPDATE_DID, null);
            }
            didReceiverRegistered = true;
            XposedBridge.log("[youzeng] did broadcast receiver registered");
        } catch (Throwable t) {
            XposedBridge.log("[youzeng] registerDidReceiver failed: " + t);
        }
    }

    private static String readDidFromXSharedPreferences() {
        String[] chosen = new String[] {null};
        long[] newest = new long[] {Long.MIN_VALUE};
        XSharedPreferences primary = null;
        try {
            primary = newPackagePrefs();
            invokeMakeWorldReadable(primary);
            primary.reload();
            File primaryFile = extractPrefsFile(primary);
            long primaryMs = primaryFile != null && primaryFile.isFile() ? primaryFile.lastModified() : 0L;
            takeNewerDid(chosen, newest, readPrefsValue(primary), primaryMs);
            if (primaryFile != null && primaryFile.isFile()) {
                takeNewerDid(
                        chosen,
                        newest,
                        YouzengModulePrefsStore.readDidFromPrefsXml(primaryFile),
                        primaryFile.lastModified());
            }
        } catch (Throwable t) {
            logXspDiag("exception: " + t, null);
        }
        for (File file : candidatePrefsFiles()) {
            if (file == null || !file.isFile()) {
                continue;
            }
            takeNewerDid(
                    chosen,
                    newest,
                    YouzengModulePrefsStore.readDidFromPrefsXml(file),
                    file.lastModified());
        }
        if (chosen[0] == null) {
            logXspDiag("key missing after reload", primary);
        }
        return chosen[0];
    }

    /** 修改时间更新的配置覆盖旧值。1001 是合法设备号，不能因为等于默认值被丢掉。 */
    private static void takeNewerDid(String[] chosen, long[] newest, String candidate, long candidateMs) {
        if (candidate == null) {
            return;
        }
        String trimmed = candidate.trim();
        if (trimmed.isEmpty()) {
            return;
        }
        if (chosen[0] == null || candidateMs >= newest[0]) {
            chosen[0] = trimmed;
            newest[0] = candidateMs;
        }
    }

    private static XSharedPreferences newPackagePrefs() throws Throwable {
        Constructor<XSharedPreferences> c = XSharedPreferences.class.getConstructor(String.class, String.class);
        return c.newInstance(MODULE_PACKAGE, YouzengConfig.MODULE_PREFS_NAME);
    }

    private static List<File> candidatePrefsFiles() {
        final String name = YouzengConfig.MODULE_PREFS_NAME;
        final int perUserRange = 100000;
        int userId = Process.myUid() / perUserRange;
        List<File> files = new ArrayList<>();
        String[] fixed = new String[]{
                "/data/misc/lspd/prefs/" + userId + "/" + MODULE_PACKAGE + "/" + name + ".xml",
                "/data/misc/lspd/prefs/0/" + MODULE_PACKAGE + "/" + name + ".xml",
                "/data/misc/" + userId + "/prefs/" + MODULE_PACKAGE + "/" + name + ".xml",
                "/data/user/" + userId + "/" + MODULE_PACKAGE + "/shared_prefs/" + name + ".xml",
                "/data/user_de/" + userId + "/" + MODULE_PACKAGE + "/shared_prefs/" + name + ".xml",
                "/data/user/0/" + MODULE_PACKAGE + "/shared_prefs/" + name + ".xml",
                "/data/user_de/0/" + MODULE_PACKAGE + "/shared_prefs/" + name + ".xml",
                "/data/data/" + MODULE_PACKAGE + "/shared_prefs/" + name + ".xml",
        };
        for (String path : fixed) {
            files.add(new File(path));
        }
        try {
            File[] miscKids = new File("/data/misc").listFiles();
            if (miscKids != null) {
                for (File kid : miscKids) {
                    files.add(new File(kid, "prefs/" + MODULE_PACKAGE + "/" + name + ".xml"));
                }
            }
        } catch (Throwable ignored) {
        }
        return files;
    }

    private static void logXspDiag(String reason, XSharedPreferences prefs) {
        if (xspDiagLogged) {
            return;
        }
        xspDiagLogged = true;
        StringBuilder sb = new StringBuilder("[youzeng] XSharedPreferences miss: ").append(reason);
        try {
            File f = prefs != null ? extractPrefsFile(prefs) : null;
            if (f != null) {
                sb.append(" file=").append(f.getAbsolutePath())
                        .append(" exists=").append(f.exists())
                        .append(" canRead=").append(f.canRead())
                        .append(" len=").append(f.exists() ? f.length() : -1);
            }
        } catch (Throwable ignored) {
        }
        XposedBridge.log(sb.toString());
    }

    private static File extractPrefsFile(XSharedPreferences prefs) {
        if (prefs == null) {
            return null;
        }
        String[] names = {"mFile", "file"};
        for (String n : names) {
            try {
                Field f = XSharedPreferences.class.getDeclaredField(n);
                f.setAccessible(true);
                Object v = f.get(prefs);
                if (v instanceof File) {
                    return (File) v;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static void invokeMakeWorldReadable(XSharedPreferences prefs) {
        if (prefs == null) {
            return;
        }
        try {
            Method m = XSharedPreferences.class.getMethod("makeWorldReadable");
            m.invoke(prefs);
        } catch (Throwable ignored) {
        }
    }

    /**
     * de.robv.android.xposed:api:82 的 compileOnly 包可能不含 {@code AndroidAppHelper}，故用系统 API 取 Application。
     */
    private static Context currentApplicationContext() {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Method m = at.getMethod("currentApplication");
            Object app = m.invoke(null);
            if (app instanceof Context) {
                return (Context) app;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    /** 将模块侧读到的 did 同步到目标进程私有 prefs，供下次冷启动在 XSP/Provider 均失败时使用。 */
    private static void persistMirrorDid(String did) {
        persistMirrorDid(did, null);
    }

    private static void persistMirrorDid(String did, Context context) {
        if (did == null) {
            return;
        }
        String v = did.trim();
        if (v.isEmpty()) {
            return;
        }
        Context ctx = context != null ? context : currentApplicationContext();
        if (ctx == null) {
            pendingMirrorDid = v;
            return;
        }
        try {
            SharedPreferences sp = ctx.getSharedPreferences(TARGET_MIRROR_PREFS_NAME, Context.MODE_PRIVATE);
            sp.edit().putString(MIRROR_KEY_MOCK_DEVICE_DID, v).commit();
            pendingMirrorDid = null;
        } catch (Throwable ignored) {
        }
    }

    private static void tryFlushPendingMirrorDid() {
        tryFlushPendingMirrorDid(null);
    }

    private static void tryFlushPendingMirrorDid(Context context) {
        String p = pendingMirrorDid;
        if (p == null) {
            return;
        }
        Context ctx = context != null ? context : currentApplicationContext();
        if (ctx == null) {
            return;
        }
        try {
            SharedPreferences sp = ctx.getSharedPreferences(TARGET_MIRROR_PREFS_NAME, Context.MODE_PRIVATE);
            sp.edit().putString(MIRROR_KEY_MOCK_DEVICE_DID, p.trim()).commit();
            pendingMirrorDid = null;
        } catch (Throwable ignored) {
        }
    }

    private static String readMirrorDid() {
        return readMirrorDid(null);
    }

    private static String readMirrorDid(Context context) {
        Context ctx = context != null ? context : currentApplicationContext();
        if (ctx == null) {
            return null;
        }
        try {
            SharedPreferences sp = ctx.getSharedPreferences(TARGET_MIRROR_PREFS_NAME, Context.MODE_PRIVATE);
            String v = sp.getString(MIRROR_KEY_MOCK_DEVICE_DID, null);
            if (v == null) {
                return null;
            }
            String t = v.trim();
            return t.isEmpty() ? null : t;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String readDidViaContentProvider() {
        return readDidViaContentProvider(null);
    }

    private static String readDidViaContentProvider(Context context) {
        Context ctx = resolverContext(context);
        if (ctx == null) {
            logProviderDiag("no context");
            return null;
        }
        Uri uri = Uri.parse(CONFIG_URI);
        try (Cursor cursor = ctx.getContentResolver().query(
                uri,
                null,
                null,
                new String[]{YouzengConfig.PREF_KEY_MOCK_DEVICE_DID},
                null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int idx = cursor.getColumnIndex("value");
                if (idx >= 0) {
                    String raw = cursor.getString(idx);
                    if (raw != null) {
                        String t = raw.trim();
                        if (!t.isEmpty()) {
                            return t;
                        }
                    }
                }
                logProviderDiag("empty value");
                return null;
            }
            logProviderDiag("empty cursor");
        } catch (Throwable t) {
            logProviderDiag(String.valueOf(t));
        }
        return null;
    }

    private static void logProviderDiag(String reason) {
        if (providerDiagLogged) {
            return;
        }
        providerDiagLogged = true;
        XposedBridge.log("[youzeng] config provider miss: " + reason);
    }

    /** Application 还没 attach 时，用当前进程里已有的 Context 去查模块 Provider。 */
    private static Context resolverContext(Context preferred) {
        if (preferred != null) {
            return preferred;
        }
        Context app = currentApplicationContext();
        if (app != null) {
            return app;
        }
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object thread = at.getMethod("currentActivityThread").invoke(null);
            if (thread == null) {
                return null;
            }
            Object sys = at.getMethod("getSystemContext").invoke(thread);
            if (sys instanceof Context) {
                return (Context) sys;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static XSharedPreferences createPrefs() throws Throwable {
        XSharedPreferences fallback = null;
        XSharedPreferences nonDefault = null;
        try {
            XSharedPreferences primary = newPackagePrefs();
            String value = readPrefsValue(primary);
            if (value != null) {
                if (!YouzengConfig.DEFAULT_MOCK_DEVICE_DID.equals(value)) {
                    return primary;
                }
                fallback = primary;
            }
        } catch (Throwable ignored) {
        }
        Throwable last = null;
        for (File file : candidatePrefsFiles()) {
            try {
                String xmlDid = YouzengModulePrefsStore.readDidFromPrefsXml(file);
                XSharedPreferences prefs = new XSharedPreferences(file);
                String value = YouzengModulePrefsStore.preferConfiguredDid(xmlDid, readPrefsValue(prefs));
                if (value == null) {
                    continue;
                }
                if (!YouzengConfig.DEFAULT_MOCK_DEVICE_DID.equals(value)) {
                    nonDefault = prefs;
                    break;
                }
                if (fallback == null) {
                    fallback = prefs;
                }
            } catch (Throwable t) {
                last = t;
            }
        }
        if (nonDefault != null) {
            return nonDefault;
        }
        if (fallback != null) {
            return fallback;
        }
        try {
            return newPackagePrefs();
        } catch (Throwable t) {
            if (last != null) {
                throw last;
            }
            throw t;
        }
    }

    private static String readPrefsValue(XSharedPreferences prefs) {
        if (prefs == null) {
            return null;
        }
        invokeMakeWorldReadable(prefs);
        prefs.reload();
        String value = prefs.getString(YouzengConfig.PREF_KEY_MOCK_DEVICE_DID, null);
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
