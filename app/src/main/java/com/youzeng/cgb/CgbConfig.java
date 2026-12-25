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

    /** 交易明细，以及资产、账户、收支、转账可用余额和收款人 */
    public static final boolean ENABLE_RPC_MOCK = true;

    /** 去除 FLAG_SECURE，让远程工具（scrcpy 等）能显示手势密码页 */
    public static final boolean ENABLE_SCREEN_CAPTURE = true;
}
