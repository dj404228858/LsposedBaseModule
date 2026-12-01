package com.youzeng.cgb;

/**
 * 广发银行 App 专用包名与开关。
 */
public final class CgbConfig {

    private CgbConfig() {
    }

    /** 广发银行手机银行 */
    public static final String TARGET_PACKAGE = "com.cgbchina.xpt";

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

    /** Bangcle DexHelper 反注入：SIGSEGV 自毁，走共享 native bypass */
    public static final boolean ENABLE_BYPASS_NATIVE = true;
}
