package com.youzeng.hook;

import android.app.Activity;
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

    // ── Activity.finish() 拦截器 ───────────────────────────────────────────────
    // DexHelper 检测到注入后通过 JNI → Java 调用 Activity.finish() 关闭 App。
    // 在启动后的前 15 秒内拦截所有 finish()/finishAffinity()/moveTaskToBack(true) 调用，
    // 记录调用栈，并阻止执行，让 App 继续存活。
    private static volatile long sInstallTimeMs = 0;
    private static volatile boolean sFinishHookActive = false;
    private static final long FINISH_BLOCK_WINDOW_MS = 120_000; // 120 秒

    private static void installFinishHook() {
        if (sFinishHookActive) return;
        sFinishHookActive = true;
        sInstallTimeMs = System.currentTimeMillis();

        XC_MethodHook blocker = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                long elapsed = System.currentTimeMillis() - sInstallTimeMs;
                if (elapsed > FINISH_BLOCK_WINDOW_MS) return; // 窗口期外放行
                // 记录调用栈
                StringBuilder sb = new StringBuilder();
                sb.append("youzeng: Activity.").append(param.method.getName())
                  .append("() BLOCKED (elapsed=").append(elapsed).append("ms) callers:");
                StackTraceElement[] st = Thread.currentThread().getStackTrace();
                int limit = Math.min(st.length, 20);
                for (int i = 2; i < limit; i++) {
                    sb.append("\n  ").append(st[i]);
                }
                XposedBridge.log(sb.toString());
                // 阻止执行
                param.setResult(null);
            }
        };

        try {
            XposedHelpers.findAndHookMethod(Activity.class, "finish", blocker);
        } catch (Throwable t) {
            XposedBridge.log("youzeng: hook Activity.finish failed: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(Activity.class, "finishAffinity", blocker);
        } catch (Throwable t) {
            XposedBridge.log("youzeng: hook Activity.finishAffinity failed: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(Activity.class, "moveTaskToBack", boolean.class, blocker);
        } catch (Throwable t) {
            XposedBridge.log("youzeng: hook Activity.moveTaskToBack failed: " + t);
        }
        try {
            // Android 系统级 finish：ActivityThread.handleDestroyActivity
            // 不在此处 hook，避免误伤系统进程
            XposedBridge.log("youzeng: Activity finish hooks installed (window=" + FINISH_BLOCK_WINDOW_MS + "ms)");
        } catch (Throwable t) {
            XposedBridge.log("youzeng: finish hook init error: " + t);
        }
    }

    public static void install(XC_LoadPackage.LoadPackageParam lpparam) {
        // ① 最早时机：handleLoadPackage 被调用时立即加载 bypass
        NativeBypassBridge.loadAndInstall();

        // ② Activity.finish() 拦截：防止 DexHelper 通过 JNI 触发 Activity.finish() 关闭 App
        installFinishHook();

        // ③ 双保险：Application.attachBaseContext 是 Java 侧最早的回调，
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
