package com.youzeng.hook;

import android.os.Handler;
import android.os.Looper;

import de.robv.android.xposed.XposedBridge;

/**
 * 共享 Native Bypass 加载器。
 *
 * <p>工商/中国/农业/广发等银行 App 均使用 Bangcle DexHelper 反注入检测，
 * 与建行相同；本类复用 {@code libyouzengccb.so} 中的 {@code youzeng_install_bangcle_bypass()}，
 * 避免为每个银行单独打包 so。</p>
 *
 * <p>调用时机：在 {@link de.robv.android.xposed.IXposedHookLoadPackage#handleLoadPackage}
 * 最早期调用，确保在目标进程加载 {@code libDexHelper.so} 之前安装好 {@code android_dlopen_ext} hook。</p>
 */
public final class NativeBypassBridge {

    private static volatile boolean sLoaded = false;

    private NativeBypassBridge() {
    }

    /** JNI 入口：映射到 {@code youzeng_install_bangcle_bypass()}，
     *  由 {@code bangcle_bypass.cpp} 中的
     *  {@code Java_com_youzeng_hook_NativeBypassBridge_install} 实现。 */
    private static native void install();

    private static native void releaseDexGate();

    /**
     * 加载完壳之后先按住 DexHelper 工人线程，等这次 newApplication 分配完再放行。
     * 放行若发生在 AllocObject 之前，一加会跳进不可执行的 boot.art 并闪退。
     */
    public static void releaseDexGateLater() {
        try {
            Looper looper = Looper.getMainLooper();
            if (looper == null) {
                releaseDexGate();
                return;
            }
            new Handler(looper).post(() -> {
                try {
                    releaseDexGate();
                } catch (Throwable t) {
                    XposedBridge.log("youzeng: releaseDexGate failed: " + t);
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("youzeng: releaseDexGateLater failed: " + t);
        }
    }

    /**
     * 加载 {@code libyouzengccb.so} 并安装 Bangcle / DexHelper bypass（幂等，多次调用安全）。
     *
     * <ul>
     *   <li>首次调用：{@code System.loadLibrary} → {@code __attribute__((constructor))} 自动运行
     *       → hook {@code android_dlopen_ext}，之后所有 dlopen 调用均经过拦截；</li>
     *   <li>同时对已加载的 libDexHelper.so 进行 in-place patch（通过 {@code dl_iterate_phdr}）；</li>
     *   <li>后续调用：由 {@code std::once_flag} 保证 C++ 侧只执行一次，Java 侧由 {@code sLoaded} 短路。</li>
     * </ul>
     */
    public static void loadAndInstall() {
        if (sLoaded) {
            return;
        }
        try {
            System.loadLibrary("youzengccb");
            install();
            sLoaded = true;
            XposedBridge.log("youzeng: NativeBypassBridge installed (bangcle/dexhelper bypass active)");
        } catch (Throwable t) {
            XposedBridge.log("youzeng: NativeBypassBridge failed: " + t);
        }
    }
}
