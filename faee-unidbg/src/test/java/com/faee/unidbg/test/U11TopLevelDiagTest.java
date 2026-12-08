package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.Assert.*;

/**
 * 诊断（非能力宣称）：验证 invokeTopLevel 精确路径（Dart_LookupLibrary + Dart_Invoke）
 * 在被判"堆扫描 candidates=0"的 App 快照上能否找到顶层函数。
 *
 * 纪律：本测试打印真实结果；LookupLibrary/Invoke 失败如实记录，不包装成通过。
 * 系统属性：
 *   faee.gate.vm / faee.gate.flutter / faee.gate.app
 *   faee.toplevel.libs   逗号分隔的候选库 URL
 *   faee.toplevel.fns    逗号分隔的候选函数名
 */
public class U11TopLevelDiagTest {
    private static final String NAME = System.getProperty("faee.gate.name", "generic");
    private static final Path VM_JSON = Paths.get(System.getProperty("faee.gate.vm"));
    private static final Path FLUTTER = Paths.get(System.getProperty("faee.gate.flutter"));
    private static final Path LIBAPP = Paths.get(System.getProperty("faee.gate.app"));
    private static final String LIBS = System.getProperty("faee.toplevel.libs", "dart:core");
    private static final String FNS = System.getProperty("faee.toplevel.fns", "print");

    @Test
    public void diagTopLevel() throws Exception {
        assertTrue("vm.json 不存在", Files.exists(VM_JSON));
        assertTrue("flutter 不存在", Files.exists(FLUTTER));
        assertTrue("app 不存在", Files.exists(LIBAPP));
        VmOffsets off = VmOffsets.load(VM_JSON);

        System.out.printf("[toplevel-%s] === invokeTopLevel 精确路径诊断 ===%n", NAME);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.toplevel." + NAME, true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue("指纹必须一致", rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.printf("[toplevel-%s] 关卡 A: %s%n", NAME, gate);
            assertTrue("关卡 A 必须真实通过", gate.passed);

            String[] urls = LIBS.split(",");
            String[] fns = FNS.split(",");
            System.out.printf("[toplevel-%s] 库探测:%n%s%n", NAME, rt.probeLibraries(urls));

            int found = 0, total = 0;
            for (String u : urls) {
                u = u.trim();
                if (u.isEmpty()) continue;
                for (String fn : fns) {
                    fn = fn.trim();
                    if (fn.isEmpty()) continue;
                    total++;
                    DartVmRuntime.InvokeResult r;
                    try {
                        r = rt.invokeTopLevel(u, fn);
                    } catch (Throwable t) {
                        System.out.printf("[toplevel-%s] INVOKE %s::%s THREW %s%n",
                                NAME, u, fn, t);
                        continue;
                    }
                    boolean noTopLevel = r.error != null && r.error.contains("No top-level method");
                    boolean hasResult = r.error == null && r.returned;
                    if (hasResult) found++;
                    System.out.printf("[toplevel-%s] %-14s %-8s %s%n",
                            NAME, u, fn,
                            hasResult ? "*** HAS RESULT ***"
                                    : noTopLevel ? "不存在(top-level)" : r.error);
                }
            }
            System.out.printf("[toplevel-%s] 汇总: %d/%d 顶层函数有真实结果%n", NAME, found, total);
            // 诊断测试：只记录真实结果，不因找不到函数而 fail。
        }
    }
}
