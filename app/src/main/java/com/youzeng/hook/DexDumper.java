package com.youzeng.hook;

import android.app.Application;
import android.content.Context;
import android.os.Process;
import android.system.Os;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * {@link YouzengConfig#DUMP_DEX} 为 true 时，通过 hook ClassLoader / DexFile 加载 API
 * 把目标进程里动态加载的 DEX 写到包自己的私有目录。不扫描 /proc/self/maps。
 *
 * <p>拦截的 API：
 * <ol>
 *   <li>{@code BaseDexClassLoader(String dexPath, ...)} —— 文件型加载，直接复制 dexPath 里列出的文件。</li>
 *   <li>{@code InMemoryDexClassLoader(ByteBuffer/ByteBuffer[], ClassLoader)} —— 内存型加载。</li>
 *   <li>{@code DexFile.openInMemoryDexFile(ByteBuffer)} —— ART 底层内存 DEX 打开。</li>
 *   <li>{@code DexFile.openInMemoryDexFiles(ByteBuffer[])} —— ART 多内存 DEX 打开（Android 9+）。</li>
 *   <li>{@code DexFile(byte[])} / {@code DexFile.openDexFile(byte[])} —— 兼容老版本 byte[] 路径。</li>
 * </ol>
 */
public final class DexDumper {

    private static final String TAG = "[youzeng][dexdump]";
    private static final int HEADER_LEN = 0x70;
    private static final int MAX_DEX = 128 * 1024 * 1024;

    private static final AtomicBoolean INSTALLED = new AtomicBoolean(false);
    private static final AtomicInteger SEQ = new AtomicInteger(0);
    private static final Set<String> SEEN = new HashSet<>();
    private static final List<byte[]> PENDING = new ArrayList<>();

    private static volatile Context appContext;
    private static volatile File outDir;

    private DexDumper() {
    }

    // ─── 入口 ─────────────────────────────────────────────────────────────────

    public static void install(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || YouzengConfig.MODULE_PACKAGE.equals(lpparam.packageName)) {
            return;
        }
        if (!YouzengConfig.DUMP_DEX) {
            return;
        }
        if (!INSTALLED.compareAndSet(false, true)) {
            return;
        }
        XposedBridge.log(TAG + " enabled for " + lpparam.packageName);
        hookApis(lpparam);
        try {
            XposedHelpers.findAndHookMethod(Application.class, "attach", Context.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            onAttached((Context) param.args[0], lpparam.packageName);
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log(TAG + " hook Application.attach failed: " + t);
        }
    }

    private static void onAttached(Context context, String pkg) {
        appContext = context;
        outDir = chooseDir(context, processTag(pkg));
        XposedBridge.log(TAG + " outDir=" + outDir.getAbsolutePath());
        // 把 hook 触发时 context 还没准备好而缓存的 dex 一起写出
        List<byte[]> queued;
        synchronized (PENDING) {
            queued = new ArrayList<>(PENDING);
            PENDING.clear();
        }
        for (byte[] dex : queued) {
            writeDex(dex, "pending");
        }
        // Bangcle / SecNeo 等壳在 Application.attach 之前把解密 dex 写到私有目录
        // 不走 ClassLoader 构造，直接扫已落盘的文件
        scanExistingDexFiles(context);
    }

    /**
     * 扫描 app 私有目录里已经存在的 DEX 文件（Bangcle 写 .cache/classes.jar 等）。
     * 只扫文件层，不递归进 youzeng_dex 自己的输出目录。
     */
    private static void scanExistingDexFiles(Context context) {
        List<File> roots = new ArrayList<>();
        roots.add(context.getFilesDir());          // files/
        roots.add(context.getCacheDir());          // cache/
        addIfNotNull(roots, context.getCodeCacheDir());  // code_cache/
        // .cache 是 getFilesDir().getParentFile()/.cache
        File dataDir = context.getFilesDir().getParentFile();
        if (dataDir != null) {
            roots.add(new File(dataDir, ".cache"));
            roots.add(new File(dataDir, "app_files"));
            roots.add(new File(dataDir, "app_dex"));
        }
        int found = 0;
        for (File root : roots) {
            found += scanDir(root, 0);
        }
        XposedBridge.log(TAG + " existingScan found=" + found);
    }

    private static void addIfNotNull(List<File> list, File f) {
        if (f != null) list.add(f);
    }

    private static int scanDir(File dir, int depth) {
        if (dir == null || !dir.isDirectory() || depth > 4) return 0;
        // 跳过自己的输出目录
        if (dir.getName().equals("youzeng_dex")) return 0;
        int found = 0;
        File[] children = dir.listFiles();
        if (children == null) return 0;
        for (File f : children) {
            if (f.isDirectory()) {
                found += scanDir(f, depth + 1);
            } else if (f.isFile()) {
                found += checkAndCopyDex(f) ? 1 : 0;
            }
        }
        return found;
    }

    private static boolean checkAndCopyDex(File f) {
        long len = f.length();
        // 忽略太小（小于完整 dex header）或太大的文件
        if (len < HEADER_LEN || len > MAX_DEX) return false;
        // 忽略 APK / VDEX / OAT / 普通 jar（ZIP magic PK）
        byte[] head = new byte[8];
        try (FileInputStream in = new FileInputStream(f)) {
            int r = 0;
            while (r < 8) { int n = in.read(head, r, 8 - r); if (n <= 0) return false; r += n; }
        } catch (Throwable t) { return false; }
        // ZIP magic → PK\x03\x04
        if (head[0] == 'P' && head[1] == 'K') return false;
        // DEX magic → dex\n03x\0
        if (dexFileSize(head, 0) >= 0 || isDexMagic(head)) {
            offerFile(f, "existingScan");
            return true;
        }
        return false;
    }

    private static boolean isDexMagic(byte[] head) {
        return head[0] == 'd' && head[1] == 'e' && head[2] == 'x' && head[3] == '\n'
                && head[4] == '0' && head[5] == '3';
    }

    // ─── Hook 注册 ─────────────────────────────────────────────────────────────

    private static void hookApis(XC_LoadPackage.LoadPackageParam lpparam) {
        hookBaseDexClassLoader(lpparam);
        hookInMemoryDexClassLoader(lpparam);
        hookDexFileOpenInMemory(lpparam);
        hookDexFileByteArray(lpparam);
    }

    /**
     * BaseDexClassLoader 文件型加载：复制 dexPath 里的每个 .dex/.jar/.apk 文件。
     * 壳将解密好的 dex 写到 app 私有目录后传给 DexClassLoader / PathClassLoader，
     * 拦截这个构造时文件已经落盘，直接读文件最可靠。
     */
    private static void hookBaseDexClassLoader(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> base = XposedHelpers.findClass(
                    "dalvik.system.BaseDexClassLoader", lpparam.classLoader);
            XposedBridge.hookAllConstructors(base, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    // 第一个参数 dexPath：冒号分隔的文件路径列表
                    Object arg0 = param.args[0];
                    if (!(arg0 instanceof String)) return;
                    String dexPath = (String) arg0;
                    if (dexPath == null || dexPath.isEmpty()) return;
                    for (String path : dexPath.split(":")) {
                        path = path.trim();
                        if (path.isEmpty()) continue;
                        offerFile(new File(path), "BaseDexCL");
                    }
                }
            });
            XposedBridge.log(TAG + " hooked BaseDexClassLoader");
        } catch (Throwable t) {
            XposedBridge.log(TAG + " hook BaseDexClassLoader failed: " + t);
        }
    }

    /**
     * InMemoryDexClassLoader 内存型加载：从 ByteBuffer / ByteBuffer[] 拿字节。
     */
    private static void hookInMemoryDexClassLoader(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> cls = XposedHelpers.findClass(
                    "dalvik.system.InMemoryDexClassLoader", lpparam.classLoader);
            XposedBridge.hookAllConstructors(cls, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    for (Object arg : param.args) {
                        offerBufferArg(arg, "InMemCL");
                    }
                }
            });
            XposedBridge.log(TAG + " hooked InMemoryDexClassLoader");
        } catch (Throwable t) {
            XposedBridge.log(TAG + " hook InMemoryDexClassLoader skipped: " + t);
        }
    }

    /**
     * DexFile.openInMemoryDexFile(ByteBuffer) 和 openInMemoryDexFiles(ByteBuffer[])
     * —— ART 在创建 InMemoryDexClassLoader 时内部调用，也有些加固直接调用。
     */
    private static void hookDexFileOpenInMemory(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> dexFile = XposedHelpers.findClass("dalvik.system.DexFile", lpparam.classLoader);
            int hooked = 0;
            for (Method m : dexFile.getDeclaredMethods()) {
                String name = m.getName();
                if (!name.equals("openInMemoryDexFile") && !name.equals("openInMemoryDexFiles")) {
                    continue;
                }
                final String src = name;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        for (Object arg : param.args) {
                            offerBufferArg(arg, "DexFile." + src);
                        }
                    }
                });
                hooked++;
            }
            if (hooked > 0) XposedBridge.log(TAG + " hooked DexFile openInMemory x" + hooked);
        } catch (Throwable t) {
            XposedBridge.log(TAG + " hook DexFile.openInMemory skipped: " + t);
        }
    }

    /**
     * DexFile(byte[]) 构造 / openDexFile(byte[]) —— 兼容老版本和部分加固。
     */
    private static void hookDexFileByteArray(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> dexFile = XposedHelpers.findClass("dalvik.system.DexFile", lpparam.classLoader);
            int hooked = 0;
            // 构造方法里有 byte[] 参数的
            for (Constructor<?> c : dexFile.getDeclaredConstructors()) {
                for (Class<?> type : c.getParameterTypes()) {
                    if (type == byte[].class) {
                        XposedBridge.hookMethod(c, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                for (Object arg : param.args) {
                                    if (arg instanceof byte[]) offerBytes((byte[]) arg, "DexFile.<init>");
                                }
                            }
                        });
                        hooked++;
                        break;
                    }
                }
            }
            // 普通方法里有 byte[] 参数且名字含 dex/open 的
            for (Method m : dexFile.getDeclaredMethods()) {
                String lname = m.getName().toLowerCase(Locale.ROOT);
                if (!lname.contains("open") && !lname.contains("dex")) continue;
                boolean hasByteArray = false;
                for (Class<?> type : m.getParameterTypes()) {
                    if (type == byte[].class) { hasByteArray = true; break; }
                }
                if (!hasByteArray) continue;
                final String src = m.getName();
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        for (Object arg : param.args) {
                            if (arg instanceof byte[]) offerBytes((byte[]) arg, "DexFile." + src);
                        }
                    }
                });
                hooked++;
            }
            if (hooked > 0) XposedBridge.log(TAG + " hooked DexFile byte[] x" + hooked);
        } catch (Throwable t) {
            XposedBridge.log(TAG + " hook DexFile byte[] skipped: " + t);
        }
    }

    // ─── 数据分发 ───────────────────────────────────────────────────────────────

    private static void offerBufferArg(Object arg, String src) {
        if (arg instanceof ByteBuffer) {
            offerBuffer((ByteBuffer) arg, src);
        } else if (arg instanceof ByteBuffer[]) {
            for (ByteBuffer buf : (ByteBuffer[]) arg) {
                offerBuffer(buf, src);
            }
        } else if (arg instanceof List) {
            for (Object item : (List<?>) arg) {
                if (item instanceof ByteBuffer) offerBuffer((ByteBuffer) item, src);
            }
        }
    }

    private static void offerBuffer(ByteBuffer buf, String src) {
        if (buf == null) return;
        byte[] raw = bytesOf(buf);
        offerBytes(raw, src);
    }

    private static void offerBytes(byte[] raw, String src) {
        byte[] dex = trimDex(raw);
        if (dex == null) return;
        XposedBridge.log(TAG + " captured dex size=" + dex.length + " from " + src);
        queue(dex, src);
    }

    private static void offerFile(File f, String src) {
        if (f == null || !f.exists() || f.length() < HEADER_LEN) return;
        // 忽略 APK / VDEX / OAT 本身，只要壳解出来的裸 dex
        String name = f.getName().toLowerCase(Locale.ROOT);
        if (name.endsWith(".apk") || name.endsWith(".vdex") || name.endsWith(".oat")
                || name.endsWith(".art") || name.endsWith(".odex")) return;
        // 验证 DEX magic
        byte[] head = new byte[HEADER_LEN];
        try (FileInputStream in = new FileInputStream(f)) {
            int read = 0;
            while (read < HEADER_LEN) {
                int n = in.read(head, read, HEADER_LEN - read);
                if (n <= 0) return;
                read += n;
            }
        } catch (Throwable t) {
            return;
        }
        if (dexFileSize(head, 0) < 0) return;  // 不是 dex
        long fileLen = f.length();
        if (fileLen > MAX_DEX) return;
        // 文件型：直接复制整个文件，不必读进内存再写
        XposedBridge.log(TAG + " captured dex file=" + f.getAbsolutePath()
                + " size=" + fileLen + " from " + src);
        queueFile(f, src);
    }

    private static void queue(byte[] dex, String src) {
        File dir = outDir;
        if (dir == null) {
            synchronized (PENDING) { PENDING.add(dex); }
            return;
        }
        writeDex(dex, src);
    }

    private static void queueFile(File src, String srcTag) {
        File dir = outDir;
        if (dir == null) {
            // 在 attach 前触发：把文件路径暂存，attach 后再复制
            synchronized (PENDING) {
                try {
                    byte[] raw = readFile(src);
                    if (raw != null) PENDING.add(raw);
                } catch (Throwable ignored) {}
            }
            return;
        }
        copyDexFile(src, dir, srcTag);
    }

    // ─── 写盘 ──────────────────────────────────────────────────────────────────

    private static boolean writeDex(byte[] dex, String src) {
        if (dexFileSize(dex, 0) != dex.length) return false;
        String key = dex.length + ":" + hex(dex, 12, 8);
        synchronized (SEEN) { if (!SEEN.add(key)) return false; }
        File dir = outDir;
        if (dir == null) return false;
        int n = SEQ.incrementAndGet();
        String version = "" + (char) dex[4] + (char) dex[5] + (char) dex[6];
        String fname = String.format(Locale.US, "%04d_%s_%d_%08x.dex",
                n, version, dex.length, u32(dex, 8));
        File dest = new File(dir, fname);
        try {
            ensureDir(dir);
            try (FileOutputStream out = new FileOutputStream(dest)) {
                out.write(dex);
            }
            chmod644(dest);
            XposedBridge.log(TAG + " wrote " + dest.getName() + " size=" + dex.length
                    + " src=" + src);
            return true;
        } catch (Throwable t) {
            XposedBridge.log(TAG + " write failed " + dest.getName() + ": " + t);
            synchronized (SEEN) { SEEN.remove(key); }
            return false;
        }
    }

    private static void copyDexFile(File src, File dir, String srcTag) {
        try {
            byte[] raw = readFile(src);
            if (raw == null) return;
            writeDex(raw, srcTag + ":" + src.getName());
        } catch (Throwable t) {
            XposedBridge.log(TAG + " copyFile failed " + src + ": " + t);
        }
    }

    private static byte[] readFile(File f) throws IOException {
        long len = f.length();
        if (len <= 0 || len > MAX_DEX) return null;
        byte[] buf = new byte[(int) len];
        try (FileInputStream in = new FileInputStream(f)) {
            int off = 0;
            while (off < buf.length) {
                int n = in.read(buf, off, buf.length - off);
                if (n <= 0) break;
                off += n;
            }
        }
        return buf;
    }

    // ─── 工具 ──────────────────────────────────────────────────────────────────

    private static byte[] bytesOf(ByteBuffer src) {
        if (src == null) return null;
        try {
            ByteBuffer dup = src.duplicate();
            if (dup.remaining() < HEADER_LEN && dup.capacity() >= HEADER_LEN) dup.clear();
            if (dup.remaining() < HEADER_LEN) return null;
            byte[] raw = new byte[dup.remaining()];
            dup.get(raw);
            return raw;
        } catch (Throwable t) {
            return null;
        }
    }

    private static byte[] trimDex(byte[] raw) {
        if (raw == null || raw.length < HEADER_LEN) return null;
        int fileSize = dexFileSize(raw, 0);
        if (fileSize < 0 || fileSize > raw.length) return null;
        if (fileSize == raw.length) return raw;
        byte[] dex = new byte[fileSize];
        System.arraycopy(raw, 0, dex, 0, fileSize);
        return dex;
    }

    /** 合法 DEX 返回 file_size，否则 -1。 */
    private static int dexFileSize(byte[] buf, int off) {
        if (buf == null || off < 0 || off + HEADER_LEN > buf.length) return -1;
        if (buf[off] != 'd' || buf[off + 1] != 'e'
                || buf[off + 2] != 'x' || buf[off + 3] != '\n') return -1;
        // version: 035~039
        if (buf[off + 4] != '0' || buf[off + 5] != '3'
                || buf[off + 6] < '5' || buf[off + 6] > '9'
                || buf[off + 7] != 0) return -1;
        int fileSize = u32(buf, off + 32);
        int headerSize = u32(buf, off + 36);
        int endian = u32(buf, off + 40);
        if (headerSize != HEADER_LEN || endian != 0x12345678) return -1;
        if (fileSize < HEADER_LEN || fileSize > MAX_DEX) return -1;
        int mapOff = u32(buf, off + 52);
        int classCount = u32(buf, off + 96);
        int classOff = u32(buf, off + 100);
        if (classCount <= 0 || classOff <= 0 || classOff >= fileSize
                || mapOff <= 0 || mapOff >= fileSize) return -1;
        return fileSize;
    }

    private static int u32(byte[] buf, int off) {
        return (buf[off] & 0xff)
                | ((buf[off + 1] & 0xff) << 8)
                | ((buf[off + 2] & 0xff) << 16)
                | ((buf[off + 3] & 0xff) << 24);
    }

    private static String hex(byte[] buf, int off, int len) {
        StringBuilder sb = new StringBuilder(len * 2);
        for (int i = 0; i < len; i++) {
            sb.append(String.format(Locale.US, "%02x", buf[off + i] & 0xff));
        }
        return sb.toString();
    }

    /** 只写目标包自己的私有目录，不写公共存储。 */
    private static File chooseDir(Context context, String proc) {
        File dir = new File(context.getFilesDir(), "youzeng_dex/" + proc);
        if (canWrite(dir)) return dir;
        File cache = new File(context.getCacheDir(), "youzeng_dex/" + proc);
        cache.mkdirs();
        return cache;
    }

    private static boolean canWrite(File dir) {
        try {
            if (!dir.isDirectory() && !dir.mkdirs()) return false;
            File probe = new File(dir, ".probe");
            try (FileOutputStream out = new FileOutputStream(probe)) { out.write('1'); }
            probe.delete();
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private static void ensureDir(File dir) {
        if (!dir.isDirectory()) dir.mkdirs();
    }

    private static void chmod644(File file) {
        try { Os.chmod(file.getAbsolutePath(), 0644); } catch (Throwable ignored) {}
    }

    private static String processTag(String pkg) {
        String raw = readCmdline();
        int cut = raw.indexOf(' ');
        if (cut > 0) raw = raw.substring(0, cut);
        if (pkg != null && raw.startsWith(pkg)) raw = raw.substring(pkg.length());
        if (raw.startsWith(":")) raw = raw.substring(1);
        if (raw.isEmpty()) raw = "main";
        return raw.replaceAll("[^A-Za-z0-9._-]", "_") + "_" + Process.myPid();
    }

    private static String readCmdline() {
        try (FileInputStream in = new FileInputStream("/proc/self/cmdline")) {
            byte[] buf = new byte[128];
            int n = in.read(buf);
            if (n <= 0) return "";
            return new String(buf, 0, n).replace('\0', ' ').trim();
        } catch (Throwable t) {
            return "";
        }
    }
}
