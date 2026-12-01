package com.youzeng.icbc;

import android.view.Surface;
import android.view.Window;
import android.view.WindowManager;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 绕过工商 APP 防录屏限制。
 *
 * <p>手势密码页（{@code DrawGestureActivity} / {@code DrawGesturePasswordActivity}）
 * 会给窗口加上 {@code FLAG_SECURE}，scrcpy 等远程工具看到的是黑屏。
 * 处理方式和建设一致：在窗口真正生效前抹掉这一位。
 * 工商另外会直接改 {@code LayoutParams} 再 {@code setAttributes}，
 * 以及给 {@link Surface} 调 {@code setSecure}，这两条也一并拦住。
 */
public final class YouzengIcbcScreenCaptureHook {

    /** WindowManager.LayoutParams.FLAG_SECURE = 0x00002000 */
    private static final int FLAG_SECURE = 0x2000;

    private static volatile boolean installed = false;

    private YouzengIcbcScreenCaptureHook() {
    }

    public static void install(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!IcbcConfig.isTargetPackage(lpparam.packageName)) {
            return;
        }
        if (installed) {
            return;
        }
        installed = true;

        try {
            XposedHelpers.findAndHookMethod(Window.class, "addFlags", int.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            int flags = (int) param.args[0];
                            if ((flags & FLAG_SECURE) != 0) {
                                param.args[0] = flags & ~FLAG_SECURE;
                                XposedBridge.log("[youzeng][icbc] Window.addFlags: stripped FLAG_SECURE, original=0x"
                                        + Integer.toHexString(flags));
                            }
                        }
                    });
            XposedBridge.log("[youzeng][icbc] ScreenCaptureHook: Window.addFlags hooked");
        } catch (Throwable t) {
            XposedBridge.log("[youzeng][icbc] ScreenCaptureHook: addFlags hook failed: " + t);
        }

        try {
            XposedHelpers.findAndHookMethod(Window.class, "setFlags", int.class, int.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            int flags = (int) param.args[0];
                            int mask = (int) param.args[1];
                            if ((flags & FLAG_SECURE) != 0 || (mask & FLAG_SECURE) != 0) {
                                param.args[0] = flags & ~FLAG_SECURE;
                                param.args[1] = mask & ~FLAG_SECURE;
                                XposedBridge.log("[youzeng][icbc] Window.setFlags: stripped FLAG_SECURE");
                            }
                        }
                    });
            XposedBridge.log("[youzeng][icbc] ScreenCaptureHook: Window.setFlags hooked");
        } catch (Throwable t) {
            XposedBridge.log("[youzeng][icbc] ScreenCaptureHook: setFlags hook failed: " + t);
        }

        try {
            XposedHelpers.findAndHookMethod(Window.class, "setAttributes", WindowManager.LayoutParams.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            WindowManager.LayoutParams lp = (WindowManager.LayoutParams) param.args[0];
                            if (lp != null && (lp.flags & FLAG_SECURE) != 0) {
                                lp.flags &= ~FLAG_SECURE;
                                XposedBridge.log("[youzeng][icbc] Window.setAttributes: stripped FLAG_SECURE");
                            }
                        }
                    });
            XposedBridge.log("[youzeng][icbc] ScreenCaptureHook: Window.setAttributes hooked");
        } catch (Throwable t) {
            XposedBridge.log("[youzeng][icbc] ScreenCaptureHook: setAttributes hook failed: " + t);
        }

        try {
            XposedHelpers.findAndHookMethod(Surface.class, "setSecure", boolean.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (Boolean.TRUE.equals(param.args[0])) {
                                param.args[0] = false;
                                XposedBridge.log("[youzeng][icbc] Surface.setSecure: forced false");
                            }
                        }
                    });
            XposedBridge.log("[youzeng][icbc] ScreenCaptureHook: Surface.setSecure hooked");
        } catch (Throwable t) {
            XposedBridge.log("[youzeng][icbc] ScreenCaptureHook: setSecure hook failed: " + t);
        }
    }
}
