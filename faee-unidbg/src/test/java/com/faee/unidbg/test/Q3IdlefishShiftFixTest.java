package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 闲鱼（Dart 2.19.6）符号错配修复诊断：用机器码指纹实测的单一平移量 +0x5418
 * 把 profile 偏移从"官方 symbolized SO"重定位到"APK 内 stripped SO"，验证关卡 A。
 *
 * 诚实纪律：本测试只观测并打印真实结果，断言"配置正确 + 指纹可定位"；
 * 关卡 A 是否通过由实测决定，不预设 PASS。若失败，打印真实 gate 供分析。
 *
 * 修正 profile 由 tools/verify_idlefish_shift.py 派生的偏移生成，
 * 路径：target/idlefish-arm64-shifted.vm.json（system property 可覆盖）。
 */
public class Q3IdlefishShiftFixTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.idlefish.shift.vm.json", "target/idlefish-arm64-shifted.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.idlefish.flutter", "../analysis/idlefish/lib/arm64-v8a/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.idlefish.app", "../analysis/idlefish/lib/arm64-v8a/libapp.so"));

    @Test
    public void shiftedProfileGateA() throws Exception {
        assumeTrue("修正 profile 不在，跳过: " + VM_JSON, Files.exists(VM_JSON));
        assumeTrue("flutter SO 不在", Files.exists(FLUTTER));
        assumeTrue("app SO 不在", Files.exists(LIBAPP));

        VmOffsets off = VmOffsets.load(VM_JSON);
        // 配置正确性（平移后偏移）
        assertEquals("平移后 version 仍应为 7", 7, off.initializeParamsVersion());
        assertEquals("Dart_Initialize 必须平移到实测 vaddr", 0x81dea8L, off.api("Dart_Initialize"));

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.idlefish.shiftfix", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();

            boolean fp = rt.verifyInitFingerprint();
            System.out.println("[shiftfix] 指纹(平移后)一致=" + fp);
            rt.patchFlags();

            DartVmRuntime.GateAResult gate = rt.callDartInitialize(3_000_000);
            System.out.println("[shiftfix] 关卡 A 实测: " + gate);
            if (gate.errorText != null) {
                System.out.println("[shiftfix] 错误串: " + gate.errorText);
            }

            // 核心断言：指纹必须在平移后吻合（证明重定位定位正确）
            assertTrue("平移后 Dart_Initialize 机器码指纹必须吻合", fp);
            // 关卡 A 结果如实记录，不强制断言通过；打印供判断
            System.out.println("[shiftfix] GATE_A_PASSED=" + gate.passed
                    + " svc=" + gate.svcCount + " errorPtr=0x"
                    + Long.toHexString(gate.errorPtr));
        }
    }
}
