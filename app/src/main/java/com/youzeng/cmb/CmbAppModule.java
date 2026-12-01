package com.youzeng.cmb;

import com.youzeng.module.AppModule;

import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 招商银行业务入口（空框架）。
 * 后续 Hook 实现在 install() 中挂载即可。
 */
public final class CmbAppModule implements AppModule {

    @Override
    public String id() {
        return "cmb";
    }

    @Override
    public String displayName() {
        return "招商银行";
    }

    @Override
    public String[] targetPackages() {
        return CmbConfig.TARGET_PACKAGES;
    }

    @Override
    public String[] autoAddScopePackages() {
        return CmbConfig.AUTO_ADD_SCOPE_PACKAGES;
    }

    @Override
    public boolean handles(String packageName) {
        return CmbConfig.isTargetPackage(packageName);
    }

    @Override
    public void install(XC_LoadPackage.LoadPackageParam lpparam) {
        XposedBridge.log("youzeng: install module=" + id() + " pkg=" + lpparam.packageName);
    }
}
