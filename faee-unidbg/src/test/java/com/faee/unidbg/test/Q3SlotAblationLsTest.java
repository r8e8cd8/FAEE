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
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 复杂函数（_parseEntry：分配、开帧、正则）上的 x3 逐槽消融。
 * max（叶子）只暴露了 0x48/0x60/0x7c8 三个槽；本测试暴露叶子函数碰不到的槽
 * （0x768 栈上限、0x40/0x48 堆顶等），得到真实脱机需求集。
 */
public class Q3SlotAblationLsTest {

    /**
     * LS 版 Thread 槽表：由 LS 桩反汇编得出（与 eBay 同构、偏移不同）：
     * 栈上限 0x688、影子 0xd0、堆顶 0x50/0x58、x22 0x88、计数器 0x6c0、
     * 暂存 0x20/0x698/0x700；另含目标函数经 x26=THR 读的 0x60/0x7c8（前轮已证必须）。
     */
    private static final long[] SLOTS = {
            0x20, 0x50, 0x58, 0x60, 0x88, 0xd0, 0x688, 0x698, 0x6c0, 0x700, 0x7c8,
    };

    @Test
    public void ablateParseEntry() throws Exception {
        assumeTrue(Files.exists(Q3StringParamConstructTest.VM_JSON));
        assumeTrue(Files.exists(Q3StringParamConstructTest.FLUTTER));
        assumeTrue(Files.exists(Q3StringParamConstructTest.LIBAPP));
        VmOffsets off = VmOffsets.load(Q3StringParamConstructTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.slotablation.ls", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3StringParamConstructTest.FLUTTER, Q3StringParamConstructTest.LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);

            long codeStart = rt.appBase() + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = rt.appBase() + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();
            Backend backend = faee.backend();

            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            CapturedFrame f = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> res[0] = rt.invokeClosureWithArgs("_parseEntry",
                            "mobile crash,2,1,bug,android,ios,1.2.0,5"));
            assertTrue("必须录到现场", f.valid());
            long thr = f.regs[3];
            System.out.printf("[slot-ls] thr=0x%x appBase=0x%x entry=0x%x dart=%s%n",
                    thr, rt.appBase(), f.entry, res[0].toString);
            byte[] code = backend.mem_read(f.entry, 160);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < code.length; i += 4) {
                int w = ByteBuffer.wrap(code, i, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                sb.append(String.format("%08x ", w));
            }
            System.out.println("[slot-ls] entry code: " + sb);

            // 参考结果：基线回放 + 解码内容
            ReplayResult base = AotDirectEntryExecutor.replay(backend, f, 2_000_000);
            assertTrue("基线回放必须 ok: " + base, base.ok());
            DartVmRuntime.ChangelogFields ref = rt.decodeChangelogEntryAt(base.endX0);
            System.out.println("[slot-ls] ref=" + ref);

            Map<Long, Long> baseVals = new LinkedHashMap<>();
            for (long s : SLOTS) {
                baseVals.put(s, read8(backend, thr + s));
            }

            int broken = 0;
            for (long s : SLOTS) {
                for (long v : new long[] {0L, 0xDEAD0000L}) {
                    long addr = thr + s;
                    String verdict;
                    try {
                        write8(backend, addr, v);
                        ReplayResult x = AotDirectEntryExecutor.replay(backend, f, 2_000_000);
                        if (!x.ok()) {
                            verdict = "★必须(故障 " + x.faults.size() + " " + x.error + ")";
                            broken++;
                        } else {
                            DartVmRuntime.ChangelogFields cur = rt.decodeChangelogEntryAt(x.endX0);
                            boolean same = cur != null && ref != null
                                    && cur.categoryValue == ref.categoryValue
                                    && cur.breakingValue == ref.breakingValue
                                    && java.util.Objects.equals(cur.text, ref.text)
                                    && cur.scopesLength == ref.scopesLength
                                    && java.util.Objects.equals(cur.scopesItems, ref.scopesItems);
                            verdict = same ? "无关" : "★必须(内容改变)";
                            if (!same) {
                                broken++;
                            }
                        }
                    } catch (Throwable t) {
                        verdict = "★必须(异常 " + t.getClass().getSimpleName() + ")";
                        broken++;
                    } finally {
                        try {
                            write8(backend, addr, baseVals.get(s));
                        } catch (Throwable ignore) {
                        }
                    }
                    System.out.printf("[slot-ls] x3+0x%-3x = 0x%-10x -> %s%n", s, v, verdict);
                }
            }
            System.out.println("[slot-ls] 汇总: " + (SLOTS.length * 2 - broken) + "/" + (SLOTS.length * 2)
                    + " 组改写不影响正确性；" + broken + " 组证明槽必须有效");
        }
    }

    private static long read8(Backend b, long addr) {
        return ByteBuffer.wrap(b.mem_read(addr, 8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static void write8(Backend b, long addr, long v) {
        b.mem_write(addr, ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array());
    }
}
