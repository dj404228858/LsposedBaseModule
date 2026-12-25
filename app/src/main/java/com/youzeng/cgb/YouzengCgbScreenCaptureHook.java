package com.youzeng.cgb;

import android.view.Surface;
import android.view.Window;
import android.view.WindowManager;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 绕过广发银行 APP 防录屏限制。
 *
 * <p>手势密码页会给窗口加上 {@code FLAG_SECURE}，
 * scrcpy / 远程工具看到的是黑屏。
 * 处理方式与工商银行一致：在窗口生效前抹掉这一位。
 * 广发同样会直接改 {@code LayoutParams} 再 {@code setAttributes}，
 * 以及给 {@link Surface} 调 {@code setSecure}，这两条也一并拦住。</p>
 */
public final class YouzengCgbScreenCaptureHook {

    /** WindowManager.LayoutParams.FLAG_SECURE = 0x00002000 */
    private static final int FLAG_SECURE = 0x2000;

    private static volatile boolean installed = false;

    private YouzengCgbScreenCaptureHook() {
    }

    public static void install(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!CgbConfig.isTargetPackage(lpparam.packageName)) {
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
                                XposedBridge.log("[youzeng][cgb] Window.addFlags: stripped FLAG_SECURE, original=0x"
                                        + Integer.toHexString(flags));
                            }
                        }
                    });
            XposedBridge.log("[youzeng][cgb] ScreenCaptureHook: Window.addFlags hooked");
        } catch (Throwable t) {
            XposedBridge.log("[youzeng][cgb] ScreenCaptureHook: addFlags hook failed: " + t);
        }

        try {
            XposedHelpers.findAndHookMethod(Window.class, "setFlags", int.class, int.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            int flags = (int) param.args[0];
                            int mask  = (int) param.args[1];
                            if ((flags & FLAG_SECURE) != 0 || (mask & FLAG_SECURE) != 0) {
                                param.args[0] = flags & ~FLAG_SECURE;
                                param.args[1] = mask  & ~FLAG_SECURE;
                                XposedBridge.log("[youzeng][cgb] Window.setFlags: stripped FLAG_SECURE");
                            }
                        }
                    });
            XposedBridge.log("[youzeng][cgb] ScreenCaptureHook: Window.setFlags hooked");
        } catch (Throwable t) {
            XposedBridge.log("[youzeng][cgb] ScreenCaptureHook: setFlags hook failed: " + t);
        }

        try {
            XposedHelpers.findAndHookMethod(Window.class, "setAttributes", WindowManager.LayoutParams.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            WindowManager.LayoutParams lp = (WindowManager.LayoutParams) param.args[0];
                            if (lp != null && (lp.flags & FLAG_SECURE) != 0) {
                                lp.flags &= ~FLAG_SECURE;
                                XposedBridge.log("[youzeng][cgb] Window.setAttributes: stripped FLAG_SECURE");
                            }
                        }
                    });
            XposedBridge.log("[youzeng][cgb] ScreenCaptureHook: Window.setAttributes hooked");
        } catch (Throwable t) {
            XposedBridge.log("[youzeng][cgb] ScreenCaptureHook: setAttributes hook failed: " + t);
        }

        try {
            XposedHelpers.findAndHookMethod(Surface.class, "setSecure", boolean.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (Boolean.TRUE.equals(param.args[0])) {
                                param.args[0] = false;
                                XposedBridge.log("[youzeng][cgb] Surface.setSecure: forced false");
                            }
                        }
                    });
            XposedBridge.log("[youzeng][cgb] ScreenCaptureHook: Surface.setSecure hooked");
        } catch (Throwable t) {
            XposedBridge.log("[youzeng][cgb] ScreenCaptureHook: setSecure hook failed: " + t);
        }
    }
}
