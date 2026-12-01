package com.youzeng.boc;

import com.youzeng.hook.YouzengBankBypassHook;
import com.youzeng.module.AppModule;

import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 中国银行业务入口。
 * native Bangcle/DexHelper bypass 与建行共用 {@link YouzengBankBypassHook}。
 */
public final class BocAppModule implements AppModule {

    @Override
    public String id() {
        return "boc";
    }

    @Override
    public String displayName() {
        return "中国银行";
    }

    @Override
    public String[] targetPackages() {
        return BocConfig.TARGET_PACKAGES;
    }

    @Override
    public String[] autoAddScopePackages() {
        return BocConfig.AUTO_ADD_SCOPE_PACKAGES;
    }

    @Override
    public boolean handles(String packageName) {
        return BocConfig.isTargetPackage(packageName);
    }

    @Override
    public void install(XC_LoadPackage.LoadPackageParam lpparam) {
        XposedBridge.log("youzeng: install module=" + id() + " pkg=" + lpparam.packageName);
        if (BocConfig.ENABLE_BYPASS_NATIVE) {
            YouzengBankBypassHook.install(lpparam);
        }
    }
}
