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
 * 决定性验证（最后一步）：+0x88 对象唯一必需字段 q6(0x30) 能否用"任意 tagged 对象"替代？
 *
 * 若任意合法 tagged 指针都能让回放跑通并解码正确，说明这个槽只是"判非空/取一个 Task 引用"，
 * 不需要从 snapshot 精确还原原始对象——那么整份 THR 现场都能从静态信息最小构造。
 * 若只有原始值可行，则必须从 snapshot 静态解出该 Task 对象，假设 1 仍是硬需要的。
 *
 * 本测试用活的 compressed heap 里已知存在的 tagged 对象做替代：
 *   - slot88 自身的 tagged 形式（heapBase+0x8081 -> 0x8083）
 *   - 录制返回的 ChangelogEntry（endX0 的 tagged 形式）
 *   - 一个明显非法但非空的 tagged 值 0x1（应失败，作为负对照）
 */
public class Q3ThrMinimalTest {

    private static final int OBJ_BYTES = 256;
    private static final long MAX_INSNS = Q3LiveDirectEntryTest.MAX_INSNS;

    @Test
    public void substituteRequiredField() throws Exception {
        assumeTrue(Files.exists(Q3StringParamConstructTest.VM_JSON));
        assumeTrue(Files.exists(Q3StringParamConstructTest.FLUTTER));
        assumeTrue(Files.exists(Q3StringParamConstructTest.LIBAPP));
        VmOffsets off = VmOffsets.load(Q3StringParamConstructTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.thrmin", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3StringParamConstructTest.FLUTTER, Q3StringParamConstructTest.LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue(rt.callDartInitialize(2_000_000).passed);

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
            final long origQ6 = read8(memSlice(orig88, 0x30));
            long heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;

            ReplayResult base = replayClean(backend, f, thr, slot60, slot88, orig60, orig88);
            String baseDec = decode(rt, base.endX0);
            System.out.printf("[thrmin] heapBase=0x%x origQ6=0x%x (->obj 0x%x) base=%s%n",
                    heapBase, origQ6, heapBase | (origQ6 & 0xffffffffL), base);
            assertTrue("基线必须通过", base.ok());

            // 候选替代值：原始值 / slot88 自身 tagged / 返回值 tagged / 非法 0x1 / 0(负对照)
            long[] candidates = {
                    origQ6,
                    (slot88 - heapBase) | 1L,
                    (base.endX0 - heapBase) | 1L,
                    0x1L,
                    0x0L
            };
            String[] labels = {"原始值", "slot88自身tagged", "返回值tagged", "非法0x1", "null(负对照)"};

            for (int i = 0; i < candidates.length; i++) {
                // +0x60 对象整块清零（已证可清零）+ +0x88 对象只填 q6
                byte[] min88 = new byte[OBJ_BYTES];
                writeInto(min88, 0x30, candidates[i]);
                backend.mem_write(slot60, new byte[OBJ_BYTES]);
                backend.mem_write(slot88, min88);
                ReplayResult r = AotDirectEntryExecutor.replay(backend, f, MAX_INSNS);
                String dec = decode(rt, r.endX0);
                boolean ok = r.ok() && baseDec.equals(dec);
                System.out.printf("[thrmin] %-16s q6=0x%x -> %s 解码一致=%b%n",
                        labels[i], candidates[i], shortRes(r), ok);
                restore(backend, thr, slot60, slot88, orig60, orig88);
            }
        }
    }

    private static ReplayResult replayClean(Backend backend, CapturedFrame f, long thr,
                                            long slot60, long slot88, byte[] orig60, byte[] orig88) {
        restore(backend, thr, slot60, slot88, orig60, orig88);
        return AotDirectEntryExecutor.replay(backend, f, MAX_INSNS);
    }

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

    private static String shortRes(ReplayResult r) {
        if (r.ok()) return "OK";
        String e = r.error == null ? "" : r.error;
        String f = r.faults.isEmpty() ? "" : r.faults.get(0);
        return "FAIL[" + e + f + "]";
    }

    private static void writeInto(byte[] dst, int off, long v) {
        byte[] b = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array();
        System.arraycopy(b, 0, dst, off, 8);
    }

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
