package com.youzeng;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.os.Looper;
import android.os.Process;

import com.youzeng.hook.YouzengConfig;

/**
 * 以 root 跑 {@code app_process}，直接改 LSPosed 的 modules_config.db。
 * 兼容两套库结构：
 * 1) 旧库：modules.mid + scope.mid，modules 上可能有 enabled / automatic_add
 * 2) LSPosed 2.x：modules 只有包名，启用状态在 modules_state，scope 直接用 module_pkg_name
 */
public final class LsposedDbPatch {
    private static final String DB = "/data/adb/lspd/config/modules_config.db";
    private static final String MODULE = YouzengConfig.MODULE_PACKAGE;

    private LsposedDbPatch() {
    }

    public static void main(String[] args) {
        System.out.println("LsposedDbPatch uid=" + Process.myUid());
        Looper.prepareMainLooper();
        SQLiteDatabase db = SQLiteDatabase.openDatabase(DB, null, SQLiteDatabase.OPEN_READWRITE);
        try {
            if (!moduleRegistered(db)) {
                System.out.println("LsposedDbPatch skip: module not in db");
                return;
            }
            if (hasTable(db, "modules_state")) {
                patchV2(db);
            } else {
                patchV1(db);
            }
            System.out.println("LsposedDbPatch ok");
        } finally {
            db.close();
        }
    }

    /** 旧库：用 mid 关联 scope。 */
    private static void patchV1(SQLiteDatabase db) {
        // 旧库不做幂等检查（结构复杂，INSERT OR REPLACE 本身幂等影响较小）
        if (hasColumn(db, "modules", "automatic_add")) {
            db.execSQL("UPDATE modules SET automatic_add=0 WHERE module_pkg_name=?",
                    new String[]{MODULE});
        }
        if (hasColumn(db, "modules", "enabled")) {
            db.execSQL("UPDATE modules SET enabled=1 WHERE module_pkg_name=?",
                    new String[]{MODULE});
        }
        // 同步 apk_path：重装后路径变化，LSPosed 读旧路径无法加载模块
        if (hasColumn(db, "modules", "apk_path")) {
            String apkPath = getOwnApkPath();
            if (apkPath != null) {
                db.execSQL("UPDATE modules SET apk_path=? WHERE module_pkg_name=?",
                        new String[]{apkPath, MODULE});
                System.out.println("LsposedDbPatch updated apk_path=" + apkPath);
            }
        }
        if (hasColumn(db, "scope", "mid")) {
            db.execSQL(
                    "DELETE FROM scope WHERE app_pkg_name=? AND mid IN "
                            + "(SELECT mid FROM modules WHERE module_pkg_name=?)",
                    new String[]{"system", MODULE});
            for (String pkg : YouzengConfig.autoAddScopePackages()) {
                db.execSQL(
                        "INSERT OR REPLACE INTO scope(mid, app_pkg_name, user_id) "
                                + "SELECT mid, ?, 0 FROM modules WHERE module_pkg_name=?",
                        new String[]{pkg, MODULE});
            }
        }
    }

    /** LSPosed 2.x：启用写 modules_state，作用域写 module_pkg_name。 */
    private static void patchV2(SQLiteDatabase db) {
        // 无论 scope 是否一致，先同步 apk_path（重装后路径变化，LSPosed 读旧路径无法加载模块）
        if (hasColumn(db, "modules", "apk_path")) {
            String apkPath = getOwnApkPath();
            if (apkPath != null) {
                db.execSQL("UPDATE modules SET apk_path=? WHERE module_pkg_name=?",
                        new String[]{apkPath, MODULE});
                System.out.println("LsposedDbPatch V2 updated apk_path=" + apkPath);
            }
        }

        // ── 幂等检查：scope 已完全一致时不再写 scope，避免 LSPosed 误判 scope 变化触发软重启 ──
        if (scopeAlreadyCorrect(db)) {
            System.out.println("LsposedDbPatch V2 scope already correct, skip");
            return;
        }
        db.execSQL(
                "INSERT OR REPLACE INTO modules_state"
                        + "(module_pkg_name, user_id, enabled, scope_request_blocked) "
                        + "VALUES (?, 0, 1, 0)",
                new String[]{MODULE});
        // 清掉所有旧 scope 记录（包括历史银行包），再精确写入当前目标
        db.execSQL("DELETE FROM scope WHERE module_pkg_name=? AND user_id=0",
                new String[]{MODULE});
        for (String pkg : YouzengConfig.autoAddScopePackages()) {
            db.execSQL(
                    "INSERT INTO scope(module_pkg_name, app_pkg_name, user_id) "
                            + "VALUES (?, ?, 0)",
                    new String[]{MODULE, pkg});
        }
        db.execSQL(
                "INSERT INTO scope(module_pkg_name, app_pkg_name, user_id) "
                        + "VALUES (?, 'android', 0)",
                new String[]{MODULE});
    }

    /**
     * 检查当前 DB 里的 scope 是否已经与期望完全一致。
     * 返回 true 时跳过写入，避免不必要的 scope 变化通知触发 LSPosed 软重启。
     */
    private static boolean scopeAlreadyCorrect(SQLiteDatabase db) {
        try {
            // 1. 模块必须已启用
            Cursor state = db.rawQuery(
                    "SELECT enabled FROM modules_state WHERE module_pkg_name=? AND user_id=0 LIMIT 1",
                    new String[]{MODULE});
            try {
                if (!state.moveToFirst()) return false;
                if (state.getInt(0) != 1) return false;
            } finally {
                state.close();
            }

            // 2. 期望的 scope 列表 = autoAddScopePackages + "android"
            java.util.Set<String> expected = new java.util.HashSet<>(
                    java.util.Arrays.asList(YouzengConfig.autoAddScopePackages()));
            expected.add("android");

            // 3. 读取现有 scope
            Cursor scope = db.rawQuery(
                    "SELECT app_pkg_name FROM scope WHERE module_pkg_name=? AND user_id=0",
                    new String[]{MODULE});
            java.util.Set<String> actual = new java.util.HashSet<>();
            try {
                while (scope.moveToNext()) {
                    actual.add(scope.getString(0));
                }
            } finally {
                scope.close();
            }

            return expected.equals(actual);
        } catch (Throwable t) {
            return false; // 查询出错时保守地执行写入
        }
    }

    /** 读取自身 APK 路径（执行 `cmd package path <pkg>` 命令），供 apk_path 更新用。 */
    private static String getOwnApkPath() {
        try {
            // `cmd package path com.youzeng` 输出: "package:/data/app/.../base.apk"
            java.lang.ProcessBuilder pb = new java.lang.ProcessBuilder(
                    "/system/bin/cmd", "package", "path", MODULE);
            pb.redirectErrorStream(true);
            java.lang.Process proc = pb.start();
            proc.waitFor();
            java.io.InputStream is = proc.getInputStream();
            java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
            byte[] tmp = new byte[512];
            int n;
            while ((n = is.read(tmp)) != -1) baos.write(tmp, 0, n);
            String out = baos.toString("UTF-8").trim();
            if (out.startsWith("package:")) {
                String path = out.substring("package:".length()).trim();
                if (!path.isEmpty()) return path;
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static boolean moduleRegistered(SQLiteDatabase db) {
        Cursor c = db.rawQuery(
                "SELECT 1 FROM modules WHERE module_pkg_name=? LIMIT 1",
                new String[]{MODULE});
        try {
            return c.moveToFirst();
        } finally {
            c.close();
        }
    }

    private static boolean hasTable(SQLiteDatabase db, String table) {
        Cursor c = db.rawQuery(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1",
                new String[]{table});
        try {
            return c.moveToFirst();
        } finally {
            c.close();
        }
    }

    private static boolean hasColumn(SQLiteDatabase db, String table, String column) {
        Cursor c = db.rawQuery("PRAGMA table_info(" + table + ")", null);
        try {
            int nameIdx = c.getColumnIndex("name");
            if (nameIdx < 0) {
                return false;
            }
            while (c.moveToNext()) {
                if (column.equalsIgnoreCase(c.getString(nameIdx))) {
                    return true;
                }
            }
            return false;
        } finally {
            c.close();
        }
    }
}
