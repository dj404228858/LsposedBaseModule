package com.youzeng.abc;

import com.youzeng.hook.YouzengBankBypassHook;
import com.youzeng.module.AppModule;

import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 农业银行业务入口。
 * native Bangcle/DexHelper bypass 与建行共用 {@link YouzengBankBypassHook}。
 */
public final class AbcAppModule implements AppModule {

    @Override
    public String id() {
        return "abc";
    }

    @Override
    public String displayName() {
        return "农业银行";
    }

    @Override
    public String[] targetPackages() {
        return AbcConfig.TARGET_PACKAGES;
    }

    @Override
    public String[] autoAddScopePackages() {
        return AbcConfig.AUTO_ADD_SCOPE_PACKAGES;
    }

    @Override
    public boolean handles(String packageName) {
        return AbcConfig.isTargetPackage(packageName);
    }

    @Override
    public void install(XC_LoadPackage.LoadPackageParam lpparam) {
        XposedBridge.log("youzeng: install module=" + id() + " pkg=" + lpparam.packageName);
        if (AbcConfig.ENABLE_BYPASS_NATIVE) {
            YouzengBankBypassHook.install(lpparam);
        }
    }
}
