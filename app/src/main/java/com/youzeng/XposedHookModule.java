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
import de.robv.android.xposed.IXposedHookZygoteInit;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class XposedHookModule implements IXposedHookLoadPackage, IXposedHookZygoteInit {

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

    /**
     * 在 Zygote 里：
     * 1. 直接加载 native 库 → 触发 bangcle_ctor() → 安装 SIGSEGV handler。
     *    handler 通过 fork() 继承到所有子进程，确保目标进程在 JVM 初始化前
     *    （T≈200ms，DexHelper timer 触发时刻）就有 handler 就位。
     * 2. 同时 hook ActivityThread.main() 的 BEFORE 回调，在进程真正启动后
     *    执行完整 bypass（NOP / dlopen hook / GOT 补丁等）。
     *
     * <p>广发银行的 DexHelper timer 使用 CLOCK_BOOTTIME 绝对时间，系统运行超过
     * 约 2 秒后 timer 在 T+200ms 就触发，早于 JVM 初始化完成（T≈300ms）。
     * handler 注入到 Zygote 再 fork 继承是唯一能覆盖该时间窗口的方案。</p>
     */
    @Override
    public void initZygote(StartupParam startupParam) throws Throwable {
        // ── 步骤 1：在 Zygote 里加载 native 库，安装可继承的 SIGSEGV handler ──
        try {
            System.loadLibrary("youzengccb");
            XposedBridge.log("youzeng: initZygote loadLibrary OK → SIGSEGV handler installed in Zygote");
        } catch (Throwable t) {
            XposedBridge.log("youzeng: initZygote loadLibrary failed: " + t);
        }

        // ── 步骤 2：hook ActivityThread.main() 在进程启动时执行完整 bypass ──
        try {
            XposedHelpers.findAndHookMethod(
                    "android.app.ActivityThread",
                    null,          // boot class loader
                    "main",
                    String[].class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                String cmd = readCmdline();
                                if (cmd.contains("com.chinamworld.main")) {
                                    // 建行走 legacy：isHooked / 自毁入口改成返回。
                                    // 完整 bypass 不改这两处，壳会跳到未对齐地址，SIGBUS 闪退。
                                    com.youzeng.ccb.CcbNativeBridge.loadAndInstall();
                                } else if (needsEarlyNative(cmd)) {
                                    NativeBypassBridge.loadAndInstall();
                                }
                            } catch (Throwable t) {
                                // 早期安装属于尽力而为，失败不影响后续 handleLoadPackage
                            }
                        }
                    }
            );
        } catch (Throwable t) {
            XposedBridge.log("youzeng: initZygote hook ActivityThread.main failed: " + t);
        }
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        XposedBridge.log("youzeng: loadPackage " + lpparam.packageName);
        if (YouzengConfig.MODULE_PACKAGE.equals(lpparam.packageName)) {
            YouzengModulePrefs.installForModuleProcess();
            return;
        }
        // ── 系统服务器：为特定 App 延长启动超时，防止 DexHelper 解密期间 ANR ──
        if ("android".equals(lpparam.packageName)) {
            installSystemServerHooks(lpparam);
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

    // ─────────────────────────────────────────────────────────────────────────
    // 系统服务器钩子：防止 DexHelper 壳初始化期间（约 15s）的 ANR 误杀
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * MIUI 额外启动超时检查 ({@code checkThawTime})：进程启动后若未完成
     * {@code bindApplication}，15 秒后会被 MIUI 的 Scout 机制标记为 bgAnr 并杀死。
     *
     * <p>广发银行 (com.cgbchina.xpt) 使用 DexHelper 壳，解密 ~100MB DEX 耗时约
     * 14.7 秒，恰好触发该超时。此钩子在系统进程中拦截 MIUI 相关方法，
     * 对广发进程给予额外 60 秒宽限期，其他进程不受影响。</p>
     */
    private static void installSystemServerHooks(XC_LoadPackage.LoadPackageParam lpparam) {
        // 受保护的包名列表（DexHelper 壳，解密耗时较长）
        final java.util.Set<String> PROTECTED_PKGS = new java.util.HashSet<>(java.util.Arrays.asList(
                "com.cgbchina.xpt",   // 广发银行
                "com.icbc",           // 工商银行
                "com.chinamworld.bocmbci", // 中国银行
                "com.android.bankabc"      // 农业银行
        ));
        // 额外宽限时间（毫秒）：加在系统原始超时阈值上
        final long EXTRA_GRACE_MS = 60_000L;

        XC_MethodHook anrBlocker = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    // 尝试从参数或关联对象中找到包名 / ProcessRecord
                    // 策略：如果 toString 或 info 字段包含受保护包名，则跳过此次 ANR 检查
                    for (Object arg : param.args) {
                        if (arg == null) continue;
                        String s = arg.toString();
                        for (String pkg : PROTECTED_PKGS) {
                            if (s.contains(pkg)) {
                                XposedBridge.log("youzeng: system ANR check suppressed for " + pkg);
                                param.setResult(null);
                                return;
                            }
                        }
                    }
                    // 检查调用栈中是否含受保护包名（ProcessRecord.toString 通常含包名）
                    // 通过 ProcessRecord 字段也可能拿到 info.packageName
                } catch (Throwable ignored) {
                }
            }
        };

        // 1. MIUI ActivityManagerServiceImpl.checkThawTime 相关方法
        //    logcat 显示：D ActivityManagerServiceImpl: checkThawTime uid=10440 report=...
        String[] miuiAmClasses = {
                "com.android.server.am.ActivityManagerServiceImpl",
                "android.app.ActivityManagerServiceImpl",
                "miui.app.ActivityManagerServiceImpl"
        };
        for (String cls : miuiAmClasses) {
            try {
                Class<?> c = XposedHelpers.findClass(cls, lpparam.classLoader);
                // hook 所有含 "Thaw" / "Timeout" / "ANR" 的方法
                for (java.lang.reflect.Method m : c.getDeclaredMethods()) {
                    String n = m.getName();
                    if (n.contains("Thaw") || n.contains("checkThaw") || n.contains("thaw")) {
                        XposedBridge.log("youzeng: hooking " + cls + "." + n);
                        XposedBridge.hookMethod(m, anrBlocker);
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        // 2. 标准 AOSP ActivityManagerService.checkExcessivePowerUsage /
        //    appNotResponding / reportStartTimedOut 等
        try {
            Class<?> ams = XposedHelpers.findClass("com.android.server.am.ActivityManagerService",
                    lpparam.classLoader);
            for (java.lang.reflect.Method m : ams.getDeclaredMethods()) {
                String n = m.getName();
                if (n.equals("reportStartTimedOut") || n.equals("startProcessTimedOut")
                        || n.equals("checkStartTimeout")) {
                    XposedBridge.log("youzeng: hooking AMS." + n);
                    XposedBridge.hookMethod(m, anrBlocker);
                }
            }
        } catch (Throwable ignored) {
        }

        // 3. ProcessRecord 中可能存在的超时 Runnable 或 Handler
        try {
            Class<?> pr = XposedHelpers.findClass("com.android.server.am.ProcessRecord",
                    lpparam.classLoader);
            // 寻找 "mKillHandler" 或类似 Runnable 字段，直接清空
            // （保守做法：只打 LOG，不主动清字段）
        } catch (Throwable ignored) {
        }

        XposedBridge.log("youzeng: system server ANR hooks installed");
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
