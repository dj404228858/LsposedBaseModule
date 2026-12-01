package com.youzeng;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.system.Os;
import android.util.Log;
import android.util.Xml;

import com.youzeng.hook.YouzengConfig;

import org.xmlpull.v1.XmlPullParser;

import java.io.File;
import java.io.FileInputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * 模块 App 进程内使用，不依赖 Xposed API。
 * <p>
 * 必须用 {@link Context#MODE_WORLD_READABLE} 打开（配合 Manifest 中 {@code xposedsharedprefs}），
 * LSPosed 才会把 prefs 写到目标进程里 {@code XSharedPreferences} 能读的路径。
 * 旧版用 {@link Context#MODE_PRIVATE} 写的值会在首次打开时迁移过来。
 */
public final class YouzengModulePrefsStore {

    private static final String TAG = "YouzengPrefsStore";

    private YouzengModulePrefsStore() {
    }

    @SuppressWarnings("deprecation")
    public static SharedPreferences openExportable(Context context) {
        try {
            return context.getSharedPreferences(YouzengConfig.MODULE_PREFS_NAME, Context.MODE_WORLD_READABLE);
        } catch (SecurityException e) {
            return context.getSharedPreferences(YouzengConfig.MODULE_PREFS_NAME, Context.MODE_PRIVATE);
        }
    }

    public static SharedPreferences openLegacy(Context context) {
        return context.getSharedPreferences(YouzengConfig.MODULE_PREFS_NAME, Context.MODE_PRIVATE);
    }

    public static String loadDid(Context context) {
        String stored = loadStoredDid(context);
        return stored != null ? stored : YouzengConfig.DEFAULT_MOCK_DEVICE_DID;
    }

    /**
     * 模块进程里真正落过盘的 did。
     * 未保存过时返回 null，调用方不要把默认值 1001 写回去。
     * <p>
     * 模块界面写入的 WORLD_READABLE 配置是权威值，1001 也算用户显式保存。
     * 只有这份还没有值时，才从旧文件里挑一个非默认号。
     */
    public static String loadStoredDid(Context context) {
        if (context == null) {
            return null;
        }
        String exported = trimToNull(openExportable(context).getString(YouzengConfig.PREF_KEY_MOCK_DEVICE_DID, null));
        if (exported != null) {
            String legacy = trimToNull(openLegacy(context).getString(YouzengConfig.PREF_KEY_MOCK_DEVICE_DID, null));
            if (!exported.equals(legacy)) {
                try {
                    openLegacy(context).edit()
                            .putString(YouzengConfig.PREF_KEY_MOCK_DEVICE_DID, exported)
                            .commit();
                } catch (Throwable ignored) {
                }
            }
            return exported;
        }
        String legacy = trimToNull(openLegacy(context).getString(YouzengConfig.PREF_KEY_MOCK_DEVICE_DID, null));
        String raw = readDidFromPrefsFiles(context);
        String chosen = preferConfiguredDid(legacy, raw);
        if (chosen == null) {
            return null;
        }
        saveDid(context, chosen, false);
        return chosen;
    }

    /**
     * 多个来源里优先取用户设置过的非默认 did。全是默认值时才返回默认值。
     */
    public static String preferConfiguredDid(String... values) {
        String first = null;
        if (values == null) {
            return null;
        }
        for (String value : values) {
            String trimmed = trimToNull(value);
            if (trimmed == null) {
                continue;
            }
            if (first == null) {
                first = trimmed;
            }
            if (!YouzengConfig.DEFAULT_MOCK_DEVICE_DID.equals(trimmed)) {
                return trimmed;
            }
        }
        return first;
    }

    public static String readDidFromPrefsXml(File file) {
        if (file == null || !file.isFile() || !file.canRead()) {
            return null;
        }
        try (FileInputStream in = new FileInputStream(file)) {
            XmlPullParser parser = Xml.newPullParser();
            parser.setInput(in, "UTF-8");
            int event = parser.getEventType();
            while (event != XmlPullParser.END_DOCUMENT) {
                if (event == XmlPullParser.START_TAG && "string".equals(parser.getName())) {
                    String name = parser.getAttributeValue(null, "name");
                    if (YouzengConfig.PREF_KEY_MOCK_DEVICE_DID.equals(name)) {
                        return trimToNull(parser.nextText());
                    }
                }
                event = parser.next();
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String readDidFromPrefsFiles(Context context) {
        List<File> files = new ArrayList<>();
        addPrefsFile(files, context);
        try {
            Context de = context.createDeviceProtectedStorageContext();
            if (de != null) {
                addPrefsFile(files, de);
            }
        } catch (Throwable ignored) {
        }
        String chosen = null;
        for (File file : files) {
            chosen = preferConfiguredDid(chosen, readDidFromPrefsXml(file));
        }
        return chosen;
    }

    private static void addPrefsFile(List<File> files, Context context) {
        if (context == null || context.getApplicationInfo() == null) {
            return;
        }
        String dataDir = context.getApplicationInfo().dataDir;
        if (dataDir == null || dataDir.isEmpty()) {
            return;
        }
        files.add(new File(dataDir, "shared_prefs/" + YouzengConfig.MODULE_PREFS_NAME + ".xml"));
    }

    public static void saveDid(Context context, String did) {
        saveDid(context, did, true);
    }

    public static void saveDid(Context context, String did, boolean notifyTarget) {
        String value = did == null ? "" : did.trim();
        SharedPreferences exported = openExportable(context);
        exported.edit()
                .putString(YouzengConfig.PREF_KEY_MOCK_DEVICE_DID, value)
                .commit();
        // 同时写入 legacy 文件，避免部分 LSPosed 只 hook WORLD_READABLE、XSP 仍读 dataDir
        try {
            SharedPreferences legacy = openLegacy(context);
            if (legacy != exported) {
                legacy.edit().putString(YouzengConfig.PREF_KEY_MOCK_DEVICE_DID, value).commit();
            }
        } catch (Throwable ignored) {
        }
        ensureWorldReadable(context);
        if (notifyTarget) {
            notifyTargetProcess(context, value);
        }
    }

    public static void ensureWorldReadable(Context context) {
        if (context == null) {
            return;
        }
        try {
            File dataDir = new File(context.getApplicationInfo().dataDir);
            File prefsDir = new File(dataDir, "shared_prefs");
            File prefsFile = new File(prefsDir, YouzengConfig.MODULE_PREFS_NAME + ".xml");
            chmod(dataDir, 0751);
            dataDir.setExecutable(true, false);
            if (prefsDir.exists() || prefsDir.mkdirs()) {
                chmod(prefsDir, 0755);
                prefsDir.setExecutable(true, false);
                prefsDir.setReadable(true, false);
            }
            if (prefsFile.exists()) {
                chmod(prefsFile, 0644);
                prefsFile.setReadable(true, false);
            }
        } catch (Throwable t) {
            Log.e(TAG, "ensureWorldReadable failed", t);
        }
    }

    private static void notifyTargetProcess(Context context, String did) {
        for (String pkg : YouzengConfig.allTargetPackages()) {
            try {
                Intent intent = new Intent(YouzengConfig.ACTION_MOCK_DEVICE_DID);
                intent.setPackage(pkg);
                intent.putExtra(YouzengConfig.PREF_KEY_MOCK_DEVICE_DID, did);
                context.sendBroadcast(intent, YouzengConfig.PERMISSION_UPDATE_DID);
            } catch (Throwable t) {
                Log.w(TAG, "notifyTargetProcess failed pkg=" + pkg, t);
            }
        }
    }

    private static void chmod(File file, int mode) {
        if (file == null || !file.exists()) {
            return;
        }
        try {
            Os.chmod(file.getAbsolutePath(), mode);
        } catch (Throwable ignored) {
        }
    }

    private static String trimToNull(String raw) {
        if (raw == null) {
            return null;
        }
        String t = raw.trim();
        return t.isEmpty() ? null : t;
    }
}
