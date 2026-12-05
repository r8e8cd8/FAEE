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
 * U11 第三阶段：在独立 Dart VM 内传入自定义实参调用闭包，验证返回值确实随参数变化。
 *
 * 纪律：不伪造 handle、不伪造返回值；任何失败都如实打印，测试断言只针对真实结果。
 */
public class U11ArgInvokeTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.vm.json", "../flutter-aot-inspector/profiles/localsend-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.vm.flutter", "../extract/elf/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.vm.app", "../extract/elf/libapp.so"));

    private static void require(String label, Path p) {
        assertTrue(label + " 不存在: " + p.toAbsolutePath(), Files.exists(p));
    }

    /**
     * 零参数叶子 + 一个实参：Dart 应精确报 "Tried calling: _emptyPatterns(\"z:\")"
     * 且 "Found: _emptyPatterns()"。这两个字符串同时证明：
     *   ① 我们用 Dart_NewStringFromCString 构造的 String handle 真实抵达 Dart 调用点；
     *   ② 参数个数被 Dart 正确计数（不是被吞掉、不是伪造成功）。
     *
     * 注意：U9 truth 里的 "z:" 是 E25 现场寄存器字符串常量，不是叶子实参；
     * 叶子是零参数函数（Dart 官方报错的签名已证实）。
     */
    @Test
    public void testZeroArgLeafRejectsExtraArg() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        System.out.println("[u11-arg] === 零参数叶子拒绝多余实参（证明 String 参数抵达）===");
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.argreject", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            DartVmRuntime.InvokeResult r = rt.invokeClosureWithArgs("_emptyPatterns", "z:");
            System.out.println("[u11-arg] _emptyPatterns(z:) = " + r);
            assertNotNull("必须真实返回（含错误）", r.error);
            assertTrue("Dart 必须看到我们传入的实参 z:：\n" + r.error,
                    r.error.contains("Tried calling: _emptyPatterns(\"z:\")"));
            assertTrue("Dart 必须识别叶子为零参数函数：\n" + r.error,
                    r.error.contains("Found: _emptyPatterns()"));
        }
    }

    @Test
    public void testArgSensitiveClosures() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        System.out.println("[u11-arg] === 独立 VM 带参数闭包调用诊断 ===");
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.arg", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.println("[u11-arg] 关卡 A: " + gate);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            // max：dart:math 的 max<T extends num>，参数敏感，应返回较大者。
            // 断言"真实返回值随实参变化且符合 Dart 语义"——这是参数传递生效的直接证据。
            DartVmRuntime.InvokeResult a = rt.invokeClosureWithArgs("max", 3, 7);
            DartVmRuntime.InvokeResult b = rt.invokeClosureWithArgs("max", 10, 2);
            System.out.println("[u11-arg] max(3,7)  = " + a);
            System.out.println("[u11-arg] max(10,2) = " + b);
            assertEquals("max(3,7) 必须返回 7", "7", a.toString);
            assertEquals("max(10,2) 必须返回 10", "10", b.toString);
            assertNull("max(3,7) 不能有错误", a.error);
            assertNull("max(10,2) 不能有错误", b.error);

            System.out.println("[u11-arg] 执行步骤尾部:");
            java.util.List<String> steps = rt.steps();
            for (int i = Math.max(0, steps.size() - 20); i < steps.size(); i++) {
                System.out.println("  " + steps.get(i));
            }
            System.out.println("[u11-arg] 补环境账本:\n" + rt.ledger().report());
        }
    }
}
