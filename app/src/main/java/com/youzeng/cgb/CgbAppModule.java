package com.youzeng.cgb;

import com.youzeng.hook.YouzengBankBypassHook;
import com.youzeng.module.AppModule;

import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 广发银行业务入口。
 * native Bangcle/DexHelper bypass 与建行共用 {@link YouzengBankBypassHook}。
 */
public final class CgbAppModule implements AppModule {

    @Override
    public String id() {
        return "cgb";
    }

    @Override
    public String displayName() {
        return "广发银行";
    }

    @Override
    public String[] targetPackages() {
        return CgbConfig.TARGET_PACKAGES;
    }

    @Override
    public String[] autoAddScopePackages() {
        return CgbConfig.AUTO_ADD_SCOPE_PACKAGES;
    }

    @Override
    public boolean handles(String packageName) {
        return CgbConfig.isTargetPackage(packageName);
    }

    @Override
    public void install(XC_LoadPackage.LoadPackageParam lpparam) {
        XposedBridge.log("youzeng: install module=" + id() + " pkg=" + lpparam.packageName);
        if (CgbConfig.ENABLE_BYPASS_NATIVE) {
            YouzengBankBypassHook.install(lpparam);
        }
        if (CgbConfig.ENABLE_RPC_MOCK) {
            YouzengCgbRpcHook.install(lpparam);
        }
        if (CgbConfig.ENABLE_SCREEN_CAPTURE) {
            YouzengCgbScreenCaptureHook.install(lpparam);
        }
    }
}
