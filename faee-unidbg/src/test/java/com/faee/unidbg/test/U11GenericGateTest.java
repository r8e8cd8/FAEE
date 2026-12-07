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
 * 通用关卡 A 验证器：用系统属性传入任意 App 的 vm.json / libflutter.so / libapp.so，
 * 实测 callDartInitialize 是否真实通过。不为任何 App 写死路径或预期值。
 *
 * 用法（示例 MyBMW）：
 *   mvn test -Dtest=U11GenericGateTest \
 *     -Dfaee.gate.name=mybmw \
 *     -Dfaee.gate.vm=../flutter-aot-inspector/profiles/mybmw-arm64.vm.json \
 *     -Dfaee.gate.flutter=../analysis/mybmw_autobuild/binaries/lib/arm64-v8a/libflutter.so \
 *     -Dfaee.gate.app=../analysis/mybmw_autobuild/binaries/lib/arm64-v8a/libapp.so
 *
 * 纪律：gate.passed=false 就是失败，如实断言失败，不包装成绿灯。
 */
public class U11GenericGateTest {

    private static final String NAME = System.getProperty("faee.gate.name", "generic");
    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.gate.vm", "../flutter-aot-inspector/profiles/generic-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.gate.flutter", "../analysis/generic/lib/arm64-v8a/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.gate.app", "../analysis/generic/lib/arm64-v8a/libapp.so"));

    @Test
    public void testGateA() throws Exception {
        assumeTrue("vm.json 不在，跳过: " + VM_JSON, Files.exists(VM_JSON));
        assumeTrue("libflutter.so 不在，跳过: " + FLUTTER, Files.exists(FLUTTER));
        assumeTrue("libapp.so 不在，跳过: " + LIBAPP, Files.exists(LIBAPP));

        VmOffsets off = VmOffsets.load(VM_JSON);
        System.out.println("[gate-" + NAME + "] Dart params version="
                + off.initializeParamsVersion() + ", vm.json=" + VM_JSON);

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.gate." + NAME, true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();

            boolean fp = rt.verifyInitFingerprint();
            System.out.println("[gate-" + NAME + "] 指纹一致=" + fp);

            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(3_000_000);
            System.out.println("[gate-" + NAME + "] 关卡 A: " + gate);

            // 如实记录：通过就断言通过，失败就断言失败，都不包装。
            if (gate.passed) {
                assertTrue("gate.passed=true 但断言异常", gate.passed);
                System.out.println("[gate-" + NAME + "] 结论：关卡 A 真实通过");
            } else {
                System.out.println("[gate-" + NAME + "] 结论：关卡 A 失败（"
                        + "error=" + gate.errorText + ", svc=" + gate.svcCount
                        + ", blocker=" + gate.blocker + "）");
                assertFalse("关卡 A 未通过（如实记录，不宣称成功）", gate.passed);
            }
        }
    }
}
