package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.AotDirectEntryExecutor;
import com.faee.unidbg.vm.AotDirectEntryExecutor.CapturedFrame;
import com.faee.unidbg.vm.AotDirectEntryExecutor.ReplayResult;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;

import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/**
 * 决定性验证：THR 里"必须还原"的槽，到底需要"原始对象内容"还是只要"可写内存 + 少量字段"？
 *
 * 依据：Q3SlotAblationLsTest 中 +0x60=0xdead0000 报"写未映射"、+0x88=0 报 NPE(task is null)，
 * 说明失败可能只是"地址不可写"或"字段缺失"，而非"对象内容必须逐字节还原"。
 *
 * 本测试不改产品代码，只在活 VM 录一次现场后修改 THR 内存并回放，如实打印通过/失败。
 * 每次回放前把所有改动过的内存恢复原文，保证变体之间状态一致。
 */
public class Q3ThrReconstructTest {

    private static final int OBJ_BYTES = 256;
    private static final long MAX_INSNS = Q3LiveDirectEntryTest.MAX_INSNS;

    @Test
    public void probeThrObjectContent() throws Exception {
        assumeTrue(Files.exists(Q3StringParamConstructTest.VM_JSON));
        assumeTrue(Files.exists(Q3StringParamConstructTest.FLUTTER));
        assumeTrue(Files.exists(Q3StringParamConstructTest.LIBAPP));
        VmOffsets off = VmOffsets.load(Q3StringParamConstructTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.thrrecon", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3StringParamConstructTest.FLUTTER, Q3StringParamConstructTest.LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);

            Backend backend = faee.backend();
            long codeStart = rt.appBase() + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = rt.appBase() + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();

            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            CapturedFrame f = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> res[0] = rt.invokeClosureWithArgs("_parseEntry", "mobile crash"));
            assertTrue(f.valid());
            final long thr = f.regs[3];

            final long slot60 = read8(backend, thr + 0x60);
            final long slot88 = read8(backend, thr + 0x88);
            final byte[] orig60 = backend.mem_read(slot60, OBJ_BYTES);
            final byte[] orig88 = backend.mem_read(slot88, OBJ_BYTES);
            System.out.printf("[thrrecon] thr=0x%x slot60=0x%x slot88=0x%x%n", thr, slot60, slot88);
            // 解读 +0x88 对象：逐 qword 打印前 16 个，标出 q6(0x30) 这个唯一必需字段
            StringBuilder q88 = new StringBuilder();
            for (int q = 0; q < 16; q++) {
                long qv = read8(memSlice(orig88, q * 8));
                q88.append(String.format("q%d@0x%x=0x%x%s ", q, q * 8, qv, q == 6 ? "★必需" : ""));
            }
            System.out.println("[thrrecon] +0x88 obj: " + q88);

            // 基线：连续两次回放，确认"每次恢复原文"后结果稳定
            ReplayResult base = replayClean(backend, f, thr, slot60, slot88, orig60, orig88);
            String baseDec = decode(rt, base.endX0);
            System.out.println("[thrrecon] baseline#1: " + base + " dec=" + baseDec);
            ReplayResult base2 = replayClean(backend, f, thr, slot60, slot88, orig60, orig88);
            String base2Dec = decode(rt, base2.endX0);
            System.out.println("[thrrecon] baseline#2: " + base2 + " dec=" + base2Dec);
            assertTrue("基线回放必须稳定", base.ok() && base2.ok() && baseDec.equals(base2Dec));

            // 变体 A：把 +0x60 指向的对象整块清零，但保持地址已映射可写
            backend.mem_write(slot60, new byte[OBJ_BYTES]);
            ReplayResult z60 = AotDirectEntryExecutor.replay(backend, f, MAX_INSNS);
            System.out.println("[thrrecon] zero(+0x60 obj): " + z60 + " dec=" + decode(rt, z60.endX0));
            restore(backend, thr, slot60, slot88, orig60, orig88);

            // 变体 B：把 +0x88 指向的对象整块清零
            backend.mem_write(slot88, new byte[OBJ_BYTES]);
            ReplayResult z88 = AotDirectEntryExecutor.replay(backend, f, MAX_INSNS);
            System.out.println("[thrrecon] zero(+0x88 obj): " + z88 + " dec=" + decode(rt, z88.endX0));
            restore(backend, thr, slot60, slot88, orig60, orig88);

            // 变体 C：逐 qword 清零 +0x88 对象，定位"最小必需字段"
            StringBuilder need = new StringBuilder();
            for (int q = 0; q < OBJ_BYTES / 8; q++) {
                byte[] mut = orig88.clone();
                for (int k = 0; k < 8; k++) {
                    mut[q * 8 + k] = 0;
                }
                backend.mem_write(slot88, mut);
                ReplayResult r = AotDirectEntryExecutor.replay(backend, f, MAX_INSNS);
                boolean ok = r.ok() && baseDec.equals(decode(rt, r.endX0));
                if (!ok) {
                    need.append(String.format("q%d(0x%x):%s ", q, q * 8, shortFail(r)));
                }
                restore(backend, thr, slot60, slot88, orig60, orig88);
            }
            System.out.println("[thrrecon] +0x88 对象必需 qword（空=整块可清零）: "
                    + (need.length() == 0 ? "无" : need));
        }
    }

    /** 恢复原文后回放。 */
    private static ReplayResult replayClean(Backend backend, CapturedFrame f, long thr,
                                            long slot60, long slot88, byte[] orig60, byte[] orig88) {
        restore(backend, thr, slot60, slot88, orig60, orig88);
        return AotDirectEntryExecutor.replay(backend, f, MAX_INSNS);
    }

    /** 把 THR 两个槽值和两个对象原文写回。 */
    private static void restore(Backend backend, long thr, long slot60, long slot88,
                                byte[] orig60, byte[] orig88) {
        write8(backend, thr + 0x60, slot60);
        write8(backend, thr + 0x88, slot88);
        backend.mem_write(slot60, orig60);
        backend.mem_write(slot88, orig88);
    }

    private static String decode(DartVmRuntime rt, long tagged) {
        try {
            return rt.decodeChangelogEntryAt(tagged).toString();
        } catch (Throwable t) {
            return "解码失败:" + t.getClass().getSimpleName();
        }
    }

    private static String shortFail(ReplayResult r) {
        String e = r.error == null ? "" : r.error;
        String f = r.faults.isEmpty() ? "" : r.faults.get(0);
        return "[" + e + f + "]";
    }

    /** 从 8 字节小端数组读 long（用于解读对象原文）。 */
    private static long read8(byte[] b) {
        return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static byte[] memSlice(byte[] src, int off) {
        byte[] out = new byte[8];
        System.arraycopy(src, off, out, 0, 8);
        return out;
    }

    private static long read8(Backend b, long addr) {
        return ByteBuffer.wrap(b.mem_read(addr, 8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static void write8(Backend b, long addr, long v) {
        b.mem_write(addr, ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array());
    }
}
