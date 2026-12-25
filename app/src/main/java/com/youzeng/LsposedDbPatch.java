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
        if (hasColumn(db, "modules", "automatic_add")) {
            db.execSQL("UPDATE modules SET automatic_add=0 WHERE module_pkg_name=?",
                    new String[]{MODULE});
        }
        if (hasColumn(db, "modules", "enabled")) {
            db.execSQL("UPDATE modules SET enabled=1 WHERE module_pkg_name=?",
                    new String[]{MODULE});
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
        db.execSQL(
                "INSERT OR REPLACE INTO modules_state"
                        + "(module_pkg_name, user_id, enabled, scope_request_blocked) "
                        + "VALUES (?, 0, 1, 0)",
                new String[]{MODULE});
        db.execSQL(
                "DELETE FROM scope WHERE module_pkg_name=? AND app_pkg_name=?",
                new String[]{MODULE, "system"});
        for (String pkg : YouzengConfig.autoAddScopePackages()) {
            db.execSQL(
                    "INSERT OR REPLACE INTO scope(module_pkg_name, app_pkg_name, user_id) "
                            + "VALUES (?, ?, 0)",
                    new String[]{MODULE, pkg});
        }
        // 系统框架 (android)：用于延长 DexHelper 壳初始化期间的 ANR 超时
        db.execSQL(
                "INSERT OR REPLACE INTO scope(module_pkg_name, app_pkg_name, user_id) "
                        + "VALUES (?, 'android', 0)",
                new String[]{MODULE});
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
