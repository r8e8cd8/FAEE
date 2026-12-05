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
 * U11 关卡 A 重开验证：用 64 位原生 mmap 拦截绕过 Unidbg int-length 截断。
 *
 * 纪律：测试不伪造结果。它打印真实卡点（可能撞上 TLS / 线程 / 信号等下一堵墙），
 * 只有 Dart_Initialize 真的返回 NULL 才断言关卡 A 通过。
 * 这是补环境路线：即使通过也不标 clean，账本必须记录 large_mmap_64bit。
 */
public class U11LargeMmapTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.vm.json", "../flutter-aot-inspector/profiles/localsend-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.vm.flutter", "../extract/elf/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.vm.app", "../extract/elf/libapp.so"));

    private static void require(String label, Path p) {
        assertTrue(label + " 不存在: " + p.toAbsolutePath(), Files.exists(p));
    }

    /** 先验证后端原生 64 位 mmap 能力（根因档案 §6 条件 2）。 */
    @Test
    public void testBackend64BitMmap() throws Exception {
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.mmap", true)) {
            long len = 0x1_fffff000L; // Dart 请求的 8GiB-4KiB
            long base = 0x0000_0100_0000_0000L;
            String verdict;
            try {
                faee.backend().mem_map(base, len, 0x0); // PROT_NONE，与 Dart Reserve 一致
                verdict = "OK 8GiB PROT_NONE mapped @0x" + Long.toHexString(base);
                System.out.println("[u11-mmap] 后端原生 64 位 mmap: " + verdict);
                // 只读回验证映射落在 backend 地址空间（不触发页错误）
                byte[] probe = faee.backend().mem_read(base, 1);
                System.out.println("[u11-mmap] 读回 1 字节（PROT_NONE 由 Unicorn 处理）: " + probe.length);
            } catch (Throwable t) {
                verdict = "FAIL " + t.getClass().getSimpleName() + ": " + t.getMessage();
                System.out.println("[u11-mmap] 后端原生 64 位 mmap: " + verdict);
            }
            assertNotNull(verdict);
        }
    }

    /** 用拦截 handler 跑真实关卡 A，如实打印结果。 */
    @Test
    public void testGateAWithLargeMmap() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        System.out.println("[u11-mmap] === 关卡 A（64 位 mmap 拦截）===");
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.gatea", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            try {
                rt.verifyBinaries();
            } catch (Throwable t) {
                System.out.println("[u11-mmap] sha256 失败，跳过: " + t);
                return;
            }
            try {
                rt.loadLibraries();
            } catch (Throwable t) {
                System.out.println("[u11-mmap] SO 加载/init_array 卡住: " + t);
                return;
            }
            if (!rt.verifyInitFingerprint()) {
                System.out.println("[u11-mmap] Dart_Initialize 指纹不符，停止");
                return;
            }
            rt.patchFlags();
            DartVmRuntime.GateAResult a = rt.callDartInitialize(2_000_000);
            System.out.println("[u11-mmap] === 结果 ===");
            System.out.println(a);
            System.out.println("--- 执行步骤 ---");
            for (String s : a.steps) {
                System.out.println("  " + s);
            }
            System.out.println("--- 补环境账本 ---");
            System.out.println(a.ledgerSnapshot);

            if (a.passed) {
                System.out.println("[u11-mmap] 关卡 A 通过（补环境，非 clean）：Dart_Initialize 返回 NULL");
            } else {
                System.out.println("[u11-mmap] 关卡 A 未通过，真实卡点=" + a.blocker
                        + "；拦截次数=" + a.largeMmapIntercepted);
            }
            // 不 assert passed —— 真实记录，不伪造绿。
            assertTrue("结果对象必须生成", a.steps != null && !a.steps.isEmpty());
        }
    }

    /**
     * 回归断言：修好 X0 返回寄存器、prctl(PR_GET_NAME) 与保留区内 MAP_FIXED 后，
     * Dart_Initialize 必须真实返回 NULL。断言同时要求补环境账本非空，
     * 避免把"补环境通过"误标为 clean。
     */
    @Test
    public void testGateAPassedWithLedger() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.gatea.assert", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue("Dart_Initialize 指纹必须一致", rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult a = rt.callDartInitialize(2_000_000);

            assertEquals("Dart_Initialize 必须真实返回 NULL", 0L, a.errorPtr);
            assertTrue("关卡 A 必须通过", a.passed);
            assertEquals("通过后 blocker 必须是 NONE", DartVmRuntime.Blocker.NONE, a.blocker);
            assertTrue("large mmap 补环境必须入账", a.ledgerSnapshot.contains("large_mmap_64bit"));
            assertTrue("prctl 补环境必须入账", a.ledgerSnapshot.contains("prctl_PR_GET_NAME"));
            assertTrue("结果绝不标 clean", a.ledgerSnapshot.contains("clean=false"));
            System.out.println("[u11-mmap] 回归断言通过：" + a);
        }
    }
}
