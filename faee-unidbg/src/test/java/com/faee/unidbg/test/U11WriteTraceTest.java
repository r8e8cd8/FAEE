package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.faee.unidbg.vm.WriteTraceHook;
import com.github.unidbg.arm.backend.Backend;
import unicorn.Arm64Const;
import unicorn.UnicornConst;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import static org.junit.Assert.*;

/**
 * U11 深度诊断：hook write/writev，捕获 Dart 在 exit_group(1) 前打印的 FATAL 信息。
 *
 * 纪律：
 *  - 捕获逻辑只读内存，不改执行语义（WriteTraceHook）。
 *  - 测试不伪造结果：先验证 iovec 64 位解析正确，再如实打印关卡 A 的 write 内容。
 */
public class U11WriteTraceTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.vm.json", "../flutter-aot-inspector/profiles/localsend-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.vm.flutter", "../extract/elf/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.vm.app", "../extract/elf/libapp.so"));

    private static void require(String label, Path p) {
        assertTrue(label + " 不存在: " + p.toAbsolutePath(), Files.exists(p));
    }

    /** 用已知 buffer 验证 writev 的 iovec 64 位小端解析，排除参数解码错误。 */
    @Test
    public void testWritevIovecParsing() throws Exception {
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.iovec", false)) {
            Backend b = faee.backend();
            long iovAddr = 0x14000000L;
            long buf1 = 0x14001000L;
            long buf2 = 0x14002000L;
            b.mem_map(iovAddr, 0x10000, UnicornConst.UC_PROT_ALL);

            String s1 = "FATAL: CHECK failed at ";
            String s2 = "dart/vm/thread.cc:123\n";
            byte[] d1 = s1.getBytes(StandardCharsets.US_ASCII);
            byte[] d2 = s2.getBytes(StandardCharsets.US_ASCII);
            b.mem_write(buf1, d1);
            b.mem_write(buf2, d2);

            // LP64 iovec: [base u64][len u64]，用高位地址验证 64 位解析
            byte[] iov = new byte[32];
            putU64(iov, 0, buf1);
            putU64(iov, 8, d1.length);
            putU64(iov, 16, buf2);
            putU64(iov, 24, d2.length);
            b.mem_write(iovAddr, iov);

            b.reg_write(Arm64Const.UC_ARM64_REG_X0, 2);       // fd=stderr
            b.reg_write(Arm64Const.UC_ARM64_REG_X1, iovAddr); // iov
            b.reg_write(Arm64Const.UC_ARM64_REG_X2, 2);       // iovcnt=2

            String trace = WriteTraceHook.capture(b, WriteTraceHook.SYS_WRITEV, 0x1234L);
            System.out.println("[u11-write] iovec 解析测试: " + trace);
            assertTrue(trace.contains("WRITEV#"));
            assertTrue(trace.contains("iov[0]"));
            assertTrue(trace.contains("iov[1]"));
            assertTrue("应解析出 buf1 内容", trace.contains("FATAL: CHECK failed at"));
            assertTrue("应解析出 buf2 内容", trace.contains("dart/vm/thread.cc:123"));
        }
    }

    /** 跑真实关卡 A，捕获 Dart 的 write/writev 输出。 */
    @Test
    public void testCaptureDartOutput() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        System.out.println("[u11-write] === 关卡 A + write/writev 捕获 ===");
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.write", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            try {
                rt.verifyBinaries();
                rt.loadLibraries();
            } catch (Throwable t) {
                System.out.println("[u11-write] 前置失败: " + t);
                return;
            }
            if (!rt.verifyInitFingerprint()) {
                System.out.println("[u11-write] 指纹不符，停止");
                return;
            }
            rt.patchFlags();
            DartVmRuntime.GateAResult a = rt.callDartInitialize(2_000_000);

            System.out.println("[u11-write] blocker=" + a.blocker + " svc=" + a.svcCount
                    + " returned=" + a.returned + " errorPtr=0x" + Long.toHexString(a.errorPtr));
            List<String> traces = a.writeTraces;
            System.out.println("[u11-write] 捕获 write/writev 共 " + traces.size() + " 条:");
            for (String t : traces) {
                System.out.println("  " + t);
            }
            // 如实断言：结果对象与捕获列表必须生成，不伪造 FATAL 存在。
            assertNotNull(a.steps);
            assertNotNull(traces);
        }
    }

    private static void putU64(byte[] a, int off, long v) {
        for (int i = 0; i < 8; i++) {
            a[off + i] = (byte) ((v >>> (8 * i)) & 0xff);
        }
    }
}
