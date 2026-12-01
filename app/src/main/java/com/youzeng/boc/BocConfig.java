package com.youzeng.boc;

/**
 * 中国银行 App 专用包名与开关。
 */
public final class BocConfig {

    private BocConfig() {
    }

    /** 中国银行手机银行 */
    public static final String TARGET_PACKAGE = "com.chinamworld.bocmbci";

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
