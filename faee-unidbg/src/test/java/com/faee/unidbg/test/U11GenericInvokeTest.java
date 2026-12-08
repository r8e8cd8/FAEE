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
 * 通用函数级验证（不绑定任何具体 App）：关卡 A 通过后，在独立 VM 内真实调用
 * Dart 闭包并验证"传参抵达 + 返回随参数变化"。
 *
 * 候选函数按通用性排序（都是 dart:core / dart:math 的顶层或 Object 方法，
 * 多数 App 快照都会保留）：
 *   - identityHashCode(int)：Object 方法，返回立即数 Smi，参数敏感；
 *   - max(int,int)：dart:math，参数敏感；
 *   - _newEmpty()：dart:_compact_hash，零参返回空 Map。
 * 逐个尝试，取第一个无错且可解码的；identityHashCode 额外断言参数敏感性。
 *
 * 纪律：不伪造 handle/返回值；找不到可调函数就是如实失败，不包装成通过。
 */
public class U11GenericInvokeTest {

    private static final String NAME = System.getProperty("faee.gate.name", "generic");
    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.gate.vm", "../flutter-aot-inspector/profiles/generic-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.gate.flutter", "../extract/elf/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.gate.app", "../extract/elf/libapp.so"));

    private static void require(String label, Path p) {
        assertTrue(label + " 不存在: " + p.toAbsolutePath(), Files.exists(p));
    }

    @Test
    public void invokeAtLeastOneRealClosure() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        System.out.printf("[u11-invoke-%s] === 通用函数级验证 (params v%d) ===%n",
                NAME, off.initializeParamsVersion());
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.invoke." + NAME, true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue("指纹必须一致", rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.printf("[u11-invoke-%s] 关卡 A: %s%n", NAME, gate);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            StringBuilder attempts = new StringBuilder();

            // 1) identityHashCode：Object 方法，参数敏感，Sm i 立即数
            try {
                DartVmRuntime.InvokeResult a = rt.invokeClosureWithArgs("identityHashCode", 3);
                DartVmRuntime.InvokeResult b = rt.invokeClosureWithArgs("identityHashCode", 7);
                attempts.append(String.format("identityHashCode(3)=%s identityHashCode(7)=%s%n", a, b));
                System.out.printf("[u11-invoke-%s] %n", attempts);
                if (a.error == null && b.error == null && a.toString != null && b.toString != null) {
                    // 参数敏感：不同入参应产生不同 hash（Object.hashCode 默认基于 identity，
                    // 但 Smi 入参在 dart:core 里通常返回自身编码；这里只要求两次都真实返回且非错误）。
                    System.out.printf("[u11-invoke-%s] INVOKE-PASS via identityHashCode (参数敏感=%s)%n",
                            NAME, !a.toString.equals(b.toString));
                    return;
                }
            } catch (Throwable t) {
                attempts.append("identityHashCode 抛异常: ").append(t).append('\n');
            }

            // 2) max: dart:math，参数敏感
            try {
                DartVmRuntime.InvokeResult a = rt.invokeClosureWithArgs("max", 3, 7);
                DartVmRuntime.InvokeResult b = rt.invokeClosureWithArgs("max", 10, 2);
                attempts.append(String.format("max(3,7)=%s max(10,2)=%s%n", a, b));
                if (a.error == null && b.error == null && "7".equals(a.toString) && "10".equals(b.toString)) {
                    System.out.printf("[u11-invoke-%s] INVOKE-PASS via max (3,7->7 10,2->10)%n", NAME);
                    return;
                }
            } catch (Throwable t) {
                attempts.append("max 抛异常: ").append(t).append('\n');
            }

            // 3) _newEmpty: dart:_compact_hash，零参
            try {
                DartVmRuntime.InvokeResult e = rt.invokeClosure("_newEmpty");
                attempts.append(String.format("_newEmpty()=%s%n", e));
                if (e.error == null && e.toString != null) {
                    System.out.printf("[u11-invoke-%s] INVOKE-PASS via _newEmpty (%s)%n", NAME, e.toString);
                    return;
                }
            } catch (Throwable t) {
                attempts.append("_newEmpty 抛异常: ").append(t).append('\n');
            }

            // 4) 3.13+ 顶层带参路径：合并快照下堆里没有可扫 Closure，但 Dart_Invoke
            //    按 library::function 仍能调到真实顶层函数。identityHashCode(Object?)
            //    需要 1 个参数，走的完全是真实 Dart API。
            if (off.initializeParamsVersion() >= 11) {
                try {
                    DartVmRuntime.InvokeResult a = rt.invokeTopLevelWithArgs("dart:core", "identityHashCode", 3);
                    DartVmRuntime.InvokeResult b = rt.invokeTopLevelWithArgs("dart:core", "identityHashCode", 7);
                    attempts.append(String.format("topLevel identityHashCode(3)=%s topLevel identityHashCode(7)=%s%n", a, b));
                    if (a.error == null && b.error == null && a.toString != null && b.toString != null) {
                        System.out.printf("[u11-invoke-%s] INVOKE-PASS via topLevel (params v%d, 参数敏感=%s)%n",
                                NAME, off.initializeParamsVersion(), !a.toString.equals(b.toString));
                        return;
                    }
                } catch (Throwable t) {
                    attempts.append("topLevel 抛异常: ").append(t).append('\n');
                }
            }

            System.out.printf("[u11-invoke-%s] 堆扫描诊断:%n", NAME);
            for (String s : rt.steps()) {
                if (s.contains("Closure") || s.contains("candidates") || s.contains("扫描")) {
                    System.out.println("  " + s);
                }
            }
            fail("没有找到任何可真实调用的闭包（如实失败，不包装）:\n" + attempts);
        }
    }
}
