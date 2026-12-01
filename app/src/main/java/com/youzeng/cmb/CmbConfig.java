package com.youzeng.cmb;

/**
 * 招商银行 App 专用包名与开关。
 */
public final class CmbConfig {

    private CmbConfig() {
    }

    /** 招商银行手机银行 */
    public static final String TARGET_PACKAGE = "cmb.pb";

    public static final String[] TARGET_PACKAGES = {
            TARGET_PACKAGE,
    };

    public static final String[] AUTO_ADD_SCOPE_PACKAGES = {
            TARGET_PACKAGE,
    };

    public static boolean isTargetPackage(String packageName) {
        return TARGET_PACKAGE.equals(packageName);
    }

    public static boolean isAutoAddScopePackage(String packageName) {
        return TARGET_PACKAGE.equals(packageName);
    }
}
