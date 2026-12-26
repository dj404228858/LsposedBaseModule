package com.youzeng;

import com.youzeng.abc.AbcConfig;
import com.youzeng.boc.BocConfig;
import com.youzeng.cgb.CgbConfig;
import com.youzeng.hook.DexDumper;
import com.youzeng.hook.NativeBypassBridge;
import com.youzeng.hook.YouzengConfig;
import com.youzeng.hook.YouzengModulePrefs;
import com.youzeng.icbc.IcbcConfig;
import com.youzeng.module.AppModule;
import com.youzeng.module.AppModuleRegistry;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class XposedHookModule implements IXposedHookLoadPackage {

    static {
        // 类加载瞬间就装 native bypass（早于 handleLoadPackage）。
        // 广发等会在 handleLoadPackage 返回前就触发 DexHelper 自毁 timer。
        // 邮储不加载：这条 so 的壳处理会让它在 LoadNativeLibrary 里空指针闪退。
        try {
            if (needsEarlyNative(readCmdline())) {
                System.loadLibrary("youzengccb");
            }
        } catch (Throwable t) {
            // 模块自身进程或非 arm64 时忽略；目标银行进程再由 NativeBypassBridge 重试
        }
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        XposedBridge.log("youzeng: loadPackage " + lpparam.packageName);
        if (YouzengConfig.MODULE_PACKAGE.equals(lpparam.packageName)) {
            YouzengModulePrefs.installForModuleProcess();
            return;
        }
        // 工商/中行/农行/广发才装完整 DexHelper bypass。
        // 建行自己走 legacy 补丁；邮储原来没有这条 native，装上会在 LoadNativeLibrary 空指针闪退。
        boolean packerBypass = needsPackerBypass(lpparam.packageName);
        if (packerBypass) {
            NativeBypassBridge.loadAndInstall();
        }
        try {
            DexDumper.install(lpparam);
            AppModule module = AppModuleRegistry.findByPackage(lpparam.packageName);
            if (module == null) {
                return;
            }
            YouzengModulePrefs.installForTargetProcess(lpparam);
            module.install(lpparam);
        } finally {
            if (packerBypass) {
                NativeBypassBridge.releaseDexGateLater();
            }
        }
    }

    private static boolean needsPackerBypass(String packageName) {
        return IcbcConfig.isTargetPackage(packageName)
                || BocConfig.isTargetPackage(packageName)
                || AbcConfig.isTargetPackage(packageName)
                || CgbConfig.isTargetPackage(packageName);
    }

    private static boolean needsEarlyNative(String cmdline) {
        if (cmdline == null || cmdline.isEmpty()) {
            return false;
        }
        return cmdline.contains("com.chinamworld.main")
                || cmdline.contains("com.icbc")
                || cmdline.contains("com.chinamworld.bocmbci")
                || cmdline.contains("com.android.bankabc")
                || cmdline.contains("com.cgbchina.xpt");
    }

    private static String readCmdline() {
        try (FileInputStream in = new FileInputStream("/proc/self/cmdline")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[128];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            return out.toString().replace('\0', ' ');
        } catch (Throwable t) {
            return "";
        }
    }
}
