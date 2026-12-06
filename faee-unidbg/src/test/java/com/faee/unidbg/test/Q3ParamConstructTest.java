package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.AotDirectEntryExecutor;
import com.faee.unidbg.vm.AotDirectEntryExecutor.CapturedFrame;
import com.faee.unidbg.vm.AotDirectEntryExecutor.ReplayResult;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Test;

import java.nio.file.Files;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 从零构造 Smi 参数：只录一次现场，之后完全不调用 Dart API，直接改写堆对象里的 Smi payload
 * 驱动出不同参数的结果。
 *
 * 对象布局实测（eBay 3.6.2 max 的 boxed-int 参数对象，见实验记录）：
 *   x2 = tagged 对象指针（raw = v & ~1）；
 *   [raw+16] 高 32 位 = Smi(a)，低 32 位须保持不变；
 *   [raw+24] = Smi(b)。
 * 给定 (a,b) 即可算出寄存器现场所需的全部参数字节，无需 Dart_NewInteger。
 *
 * 诚实边界：初始现场仍需一次正常调用录制（拿到对象指针与栈/context/THR）；本测试验证的是
 * "现场录制一次后，参数值可脱离 Dart API 任意构造"，不宣称"完全无现场从零启动 VM"。
 */
public class Q3ParamConstructTest {

    private static void require(String label, java.nio.file.Path p) {
        assumeTrue(label + " 不在，跳过", Files.exists(p));
    }

    @Test
    public void constructSmiParamsDirectly() throws Exception {
        require("vm.json", Q3LiveDirectEntryTest.VM_JSON);
        require("libflutter.so", Q3LiveDirectEntryTest.FLUTTER);
        require("libapp.so", Q3LiveDirectEntryTest.LIBAPP);
        VmOffsets off = VmOffsets.load(Q3LiveDirectEntryTest.VM_JSON);

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.paramconstruct", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3LiveDirectEntryTest.FLUTTER, Q3LiveDirectEntryTest.LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);

            long appBase = rt.appBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();
            long heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            Backend backend = faee.backend();

            // 只录一次现场（基线 a=3,b=7）；后续所有参数组不再调用 Dart API
            final DartVmRuntime.InvokeResult[] baseline = new DartVmRuntime.InvokeResult[1];
            CapturedFrame frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> baseline[0] = rt.invokeClosureWithArgs("max", 3, 7));
            assertEquals("基线真值", "7", baseline[0].toString);
            assertTrue("现场有效", frame.valid());

            long objRaw = frame.regs[2] & ~1L;
            long originalWord16 = readU64(backend, objRaw + 16);
            long low32 = originalWord16 & 0xFFFFFFFFL;

            // 多组参数：只改堆对象 payload + 回放，全程 0 次 Dart API
            int[][] cases = {{10, 2}, {42, 9}, {100, 100}, {7, 3}};
            for (int[] c : cases) {
                int a = c[0], b = c[1], expected = Math.max(a, b);
                backend.mem_write(objRaw + 16, u64(((long) a << 1) << 32 | low32));
                backend.mem_write(objRaw + 24, u64((long) b << 1));

                ReplayResult r = AotDirectEntryExecutor.replay(backend, frame, Q3LiveDirectEntryTest.MAX_INSNS);
                long expectedX0 = heapBase + ((long) expected << 1);
                System.out.printf("[q3-param] max(%d,%d) insns=%d endPc=0x%x endX0=0x%x expected=0x%x faults=%d%n",
                        a, b, r.insns, r.endPc, r.endX0, expectedX0, r.faults.size());
                assertTrue("回放不得异常/越界 max(%d,%d): %s".formatted(a, b, r), r.ok());
                assertEquals("必须停在 ret", frame.ret, r.endPc);
                assertEquals("从零构造 Smi 参数 max(%d,%d)".formatted(a, b), expectedX0, r.endX0);
            }
        }
    }

    private static long readU64(Backend backend, long addr) {
        byte[] m = backend.mem_read(addr, 8);
        long v = 0;
        for (int i = 0; i < 8; i++) {
            v |= (m[i] & 0xFFL) << (8 * i);
        }
        return v;
    }

    private static byte[] u64(long v) {
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) {
            b[i] = (byte) (v >>> (8 * i));
        }
        return b;
    }
}
