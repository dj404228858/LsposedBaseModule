package com.youzeng;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.util.Log;

import com.youzeng.hook.YouzengConfig;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 插件自动更新：拉 {@code /api/plugin/version}，发现更高 version_code 就下载 APK，
 * 再用 Root 的 {@code pm install -r} 直接装上。
 */
public final class YouzengPluginUpdater {
    public interface Callback {
        void onProgress(String message);

        void onDone(boolean ok, String message);
    }

    private static final String TAG = "youzeng-update";
    private static final ExecutorService IO = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "youzeng-plugin-update");
        t.setDaemon(true);
        return t;
    });
    private static final AtomicBoolean IN_FLIGHT = new AtomicBoolean(false);

    private YouzengPluginUpdater() {
    }

    public static void checkAndUpdate(Context context, boolean suGranted, Callback callback) {
        if (!IN_FLIGHT.compareAndSet(false, true)) {
            notifyDone(callback, false, "正在更新，请稍候。");
            return;
        }
        final Context app = context.getApplicationContext();
        IO.execute(() -> {
            try {
                runUpdate(app, suGranted, callback);
            } catch (Exception e) {
                Log.w(TAG, "update failed", e);
                notifyDone(callback, false, "更新失败：" + e.getMessage());
            } finally {
                IN_FLIGHT.set(false);
            }
        });
    }

    private static void runUpdate(Context app, boolean suGranted, Callback callback) throws Exception {
        notifyProgress(callback, "正在检查新版本…");
        JSONObject root = getJson(YouzengConfig.MOCK_API_ORIGIN + "/api/plugin/version");
        if (!root.optBoolean("ok", false)) {
            notifyDone(callback, false, "检查版本失败：" + root.optString("error", "接口返回异常"));
            return;
        }
        JSONObject data = root.optJSONObject("data");
        if (data == null) {
            notifyDone(callback, false, "检查版本失败：没有版本信息");
            return;
        }
        int remoteCode = data.optInt("version_code", 0);
        String remoteName = data.optString("version_name", "");
        boolean apkReady = data.optBoolean("apk_ready", false);
        int localCode = localVersionCode(app);
        String localName = localVersionName(app);
        if (remoteCode <= 0 || !apkReady) {
            notifyDone(callback, false, "服务器还没有可安装的插件包。");
            return;
        }
        if (remoteCode <= localCode) {
            notifyDone(callback, true, "已是最新版本 " + localName + "（" + localCode + "）。");
            return;
        }

        notifyProgress(callback, "发现新版本 " + remoteName + "（" + remoteCode + "），正在下载…");
        File dir = app.getExternalFilesDir("update");
        if (dir == null) {
            dir = new File(app.getFilesDir(), "update");
        }
        if (!dir.exists() && !dir.mkdirs()) {
            notifyDone(callback, false, "无法创建下载目录");
            return;
        }
        File apk = new File(dir, "youzeng-plugin.apk");
        downloadToFile(YouzengConfig.MOCK_API_ORIGIN + "/api/plugin/apk", apk, callback);
        if (!looksLikeApk(apk)) {
            notifyDone(callback, false, "下载的文件不是有效 APK");
            return;
        }
        PackageInfo archive = app.getPackageManager().getPackageArchiveInfo(apk.getAbsolutePath(), 0);
        if (archive == null || archive.packageName == null
                || !YouzengConfig.MODULE_PACKAGE.equals(archive.packageName)) {
            notifyDone(callback, false, "下载的安装包不是本插件");
            return;
        }
        int apkCode = archiveVersionCode(archive);
        if (apkCode > 0 && apkCode < remoteCode) {
            notifyDone(callback, false, "安装包版本低于服务器声明的版本");
            return;
        }

        if (!suGranted) {
            notifyDone(callback, false, "请先授权 Root，再点自动更新。");
            return;
        }

        notifyProgress(callback, "正在安装 " + remoteName + "…");
        String apkPath = apk.getAbsolutePath().replace("'", "'\\''");
        String cmd = "cp '" + apkPath + "' /data/local/tmp/youzeng-plugin.apk"
                + " && chmod 644 /data/local/tmp/youzeng-plugin.apk"
                + " && pm install -r -d /data/local/tmp/youzeng-plugin.apk";
        String out = suCommand(cmd, 60L);
        Log.i(TAG, "pm install: " + out);
        if (out != null && out.contains("Success")) {
            notifyDone(callback, true, "已更新到 " + remoteName + "。请重新打开插件。");
            return;
        }
        String detail = out == null || out.trim().isEmpty() ? "安装没有返回结果" : out.trim();
        notifyDone(callback, false, "安装失败：" + detail);
    }

    private static JSONObject getJson(String url) throws Exception {
        HttpURLConnection conn = open(url, 8000, 15000);
        try {
            int code = conn.getResponseCode();
            InputStream in = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String body = readAll(in);
            if (code != 200) {
                throw new IllegalStateException("HTTP " + code + (body.isEmpty() ? "" : (": " + body)));
            }
            return new JSONObject(body);
        } finally {
            conn.disconnect();
        }
    }

    private static void downloadToFile(String url, File dest, Callback callback) throws Exception {
        HttpURLConnection conn = open(url, 8000, 60000);
        File tmp = new File(dest.getAbsolutePath() + ".tmp");
        try {
            int code = conn.getResponseCode();
            if (code != 200) {
                throw new IllegalStateException("下载失败 HTTP " + code);
            }
            int total = conn.getContentLength();
            try (InputStream in = conn.getInputStream();
                 FileOutputStream out = new FileOutputStream(tmp)) {
                byte[] buf = new byte[16 * 1024];
                int n;
                int written = 0;
                int lastPct = -1;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    written += n;
                    if (total > 0) {
                        int pct = (int) ((written * 100L) / total);
                        if (pct != lastPct && pct % 10 == 0) {
                            lastPct = pct;
                            notifyProgress(callback, "正在下载… " + pct + "%");
                        }
                    }
                }
                out.flush();
            }
            if (dest.exists() && !dest.delete()) {
                Log.w(TAG, "could not replace old apk");
            }
            if (!tmp.renameTo(dest)) {
                throw new IllegalStateException("保存安装包失败");
            }
        } finally {
            conn.disconnect();
            if (tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }
    }

    private static HttpURLConnection open(String url, int connectMs, int readMs) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(connectMs);
        conn.setReadTimeout(readMs);
        conn.setInstanceFollowRedirects(true);
        conn.setRequestProperty("Accept", "*/*");
        conn.setRequestProperty("User-Agent", "youzeng-plugin-updater");
        return conn;
    }

    private static boolean looksLikeApk(File apk) {
        if (apk == null || !apk.exists() || apk.length() < 4) {
            return false;
        }
        try (InputStream in = new java.io.FileInputStream(apk)) {
            return in.read() == 'P' && in.read() == 'K';
        } catch (Exception e) {
            return false;
        }
    }

    private static int localVersionCode(Context app) {
        try {
            PackageInfo info = app.getPackageManager().getPackageInfo(app.getPackageName(), 0);
            return archiveVersionCode(info);
        } catch (PackageManager.NameNotFoundException e) {
            return 0;
        }
    }

    private static String localVersionName(Context app) {
        try {
            PackageInfo info = app.getPackageManager().getPackageInfo(app.getPackageName(), 0);
            return info.versionName == null ? "" : info.versionName;
        } catch (PackageManager.NameNotFoundException e) {
            return "";
        }
    }

    private static int archiveVersionCode(PackageInfo info) {
        if (Build.VERSION.SDK_INT >= 28) {
            return (int) info.getLongVersionCode();
        }
        return info.versionCode;
    }

    private static String suCommand(String command, long timeoutSec) {
        Process process = null;
        try {
            process = new ProcessBuilder("su", "-c", command)
                    .redirectErrorStream(true)
                    .start();
            try {
                process.getOutputStream().close();
            } catch (Exception ignored) {
            }
            final Process running = process;
            final StringBuilder out = new StringBuilder();
            Thread gobbler = new Thread(() -> {
                try {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = running.getInputStream().read(buf)) > 0) {
                        synchronized (out) {
                            out.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                        }
                    }
                } catch (Exception ignored) {
                }
            }, "youzeng-update-su");
            gobbler.setDaemon(true);
            gobbler.start();
            boolean finished;
            if (timeoutSec > 0L && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                finished = process.waitFor(timeoutSec, java.util.concurrent.TimeUnit.SECONDS);
            } else {
                process.waitFor();
                finished = true;
            }
            if (!finished) {
                process.destroyForcibly();
                return "安装超时";
            }
            gobbler.join(1000L);
            synchronized (out) {
                return out.toString();
            }
        } catch (Exception e) {
            Log.w(TAG, "su install failed", e);
            return e.getMessage();
        } finally {
            if (process != null) {
                process.destroy();
            }
        }
    }

    private static String readAll(InputStream in) throws Exception {
        if (in == null) {
            return "";
        }
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) {
            bos.write(buf, 0, n);
        }
        return bos.toString(StandardCharsets.UTF_8.name());
    }

    private static void notifyProgress(Callback callback, String message) {
        if (callback != null) {
            callback.onProgress(message);
        }
    }

    private static void notifyDone(Callback callback, boolean ok, String message) {
        if (callback != null) {
            callback.onDone(ok, message);
        }
    }
}
