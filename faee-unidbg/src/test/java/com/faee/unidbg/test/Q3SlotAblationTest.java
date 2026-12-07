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
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.Assume.assumeTrue;

/**
 * x3（Thread 状态）逐槽消融：桩经 x26=x3 访问的每个槽单独改写，
 * 观察回放是否仍然正确 —— 决定该槽是「静态可推 / 必须 snapshot / 运行期维护」。
 */
public class Q3SlotAblationTest {

    private static final long[] SLOTS = {
            0x20, 0x40, 0x48, 0x60, 0x78, 0xb8, 0x768, 0x778, 0x7a0, 0x7c8, 0x7f0,
    };

    @Test
    public void ablateEbay() throws Exception {
        assumeTrue(java.nio.file.Files.exists(Q3LiveDirectEntryTest.VM_JSON));
        VmOffsets off = VmOffsets.load(Q3LiveDirectEntryTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.slot.ablation", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3LiveDirectEntryTest.FLUTTER, Q3LiveDirectEntryTest.LIBAPP, true, false);
            Q3FrameDiffTest.init(rt);
            long[] range = Q3FrameDiffTest.codeRange(rt, off);
            Backend backend = faee.backend();
            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            CapturedFrame f = AotDirectEntryExecutor.record(backend, range[0], range[1],
                    () -> res[0] = rt.invokeClosureWithArgs("max", 10, 2));
            long thr = f.regs[3];
            ReplayResult baseline = AotDirectEntryExecutor.replay(backend, f, Q3LiveDirectEntryTest.MAX_INSNS);
            System.out.printf("[slot] thr=0x%x baseline max(10,2) -> ok=%b endX0=0x%x dart=%s%n",
                    thr, baseline.ok(), baseline.endX0, res[0].toString);
            long expected = baseline.endX0;

            // 基线值快照
            Map<Long, Long> base = new LinkedHashMap<>();
            for (long s : SLOTS) {
                base.put(s, read8(backend, thr + s));
            }

            for (long[] mv : new long[][] {
                    {0, 0},                    // 清零
                    {0, 0xDEAD0000L},          // 垃圾值（低32）
                    {0, 0xDEAD0000_00000000L}, // 垃圾值（高32）
            }) {
                for (long s : SLOTS) {
                    long addr = thr + s;
                    try {
                        write8(backend, addr, mv[1]);
                        ReplayResult x = AotDirectEntryExecutor.replay(backend, f, Q3LiveDirectEntryTest.MAX_INSNS);
                        boolean right = x.ok() && x.endX0 == expected;
                        System.out.printf("[slot] x3+0x%-3x = 0x%-16x -> ok=%b endX0=0x%x %s faults=%d err=%s%n",
                                s, mv[1], x.ok(), x.endX0, right ? "结果正确" : "★结果改变",
                                x.faults.size(), x.error);
                    } catch (Throwable t) {
                        System.out.printf("[slot] x3+0x%-3x 写/跑失败: %s%n", s, t.getMessage());
                    } finally {
                        try {
                            write8(backend, addr, base.get(s));
                        } catch (Throwable ignore) {
                        }
                    }
                }
                break_after(mv);
            }
        }
    }

    /** 只跑第一组（清零）+ 第二组，第三组留手动开关，避免输出过长。 */
    private static int runs = 0;
    private static void break_after(long[] mv) {
        runs++;
    }

    private static long read8(Backend b, long addr) {
        return ByteBuffer.wrap(b.mem_read(addr, 8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static void write8(Backend b, long addr, long v) {
        b.mem_write(addr, ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array());
    }
}
