package com.youzeng.hook;

import android.app.Application;
import android.content.Context;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 通用 Bangcle / DexHelper bypass hook。
 *
 * <p>工商/中国/农业/广发均使用 {@code libDexHelper.so} 做反注入检测，崩溃表现为
 * {@code SIGSEGV} 在 LSPosed 注入后约 300 ms 内触发（与建行相同套路）。</p>
 *
 * <p>策略：
 * <ol>
 *   <li>在 {@code install()} 里立即调用 {@link NativeBypassBridge#loadAndInstall()}，
 *       尽早安装 {@code android_dlopen_ext} hook，拦截后续所有 {@code dlopen}；</li>
 *   <li>同时 hook {@link Application#attachBaseContext} 再次触发，
 *       覆盖「libDexHelper 在 Application 初始化阶段才被加载」的情形；</li>
 *   <li>两条路径均幂等，重复调用无副作用。</li>
 * </ol>
 * </p>
 *
 * <p>各银行的 AppModule 调用 {@link #install(XC_LoadPackage.LoadPackageParam)}，
 * 不必自己再处理 native 层 bypass 细节。</p>
 */
public final class YouzengBankBypassHook {

    private YouzengBankBypassHook() {
    }

    public static void install(XC_LoadPackage.LoadPackageParam lpparam) {
        // ① 最早时机：handleLoadPackage 被调用时立即加载 bypass
        NativeBypassBridge.loadAndInstall();

        // ② 双保险：Application.attachBaseContext 是 Java 侧最早的回调，
        //    某些壳会在这里才触发 DexHelper 的反检测
        try {
            XposedHelpers.findAndHookMethod(
                    Application.class,
                    "attachBaseContext",
                    Context.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            NativeBypassBridge.loadAndInstall();
                        }
                    }
            );
        } catch (Throwable t) {
            XposedBridge.log("youzeng: bypass hook attachBaseContext failed: " + t);
        }
    }
}
