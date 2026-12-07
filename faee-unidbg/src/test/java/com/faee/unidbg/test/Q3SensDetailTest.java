package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.AotDirectEntryExecutor;
import com.faee.unidbg.vm.AotDirectEntryExecutor.CapturedFrame;
import com.faee.unidbg.vm.AotDirectEntryExecutor.ReplayResult;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Test;

import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/** 灵敏度矛盾排查：x26 清零为何仍能跑通。 */
public class Q3SensDetailTest {
    @Test
    public void detail() throws Exception {
        assumeTrue(java.nio.file.Files.exists(Q3LiveDirectEntryTest.VM_JSON));
        VmOffsets off = VmOffsets.load(Q3LiveDirectEntryTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.sensdetail", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3LiveDirectEntryTest.FLUTTER, Q3LiveDirectEntryTest.LIBAPP, true, false);
            Q3FrameDiffTest.init(rt);
            long[] range = Q3FrameDiffTest.codeRange(rt, off);
            Backend backend = faee.backend();
            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            CapturedFrame f = AotDirectEntryExecutor.record(backend, range[0], range[1],
                    () -> res[0] = rt.invokeClosureWithArgs("max", 10, 2));
            for (long a : new long[] {0x28, 0x40, 0x768, 0x78}) {
                try {
                    System.out.printf("[sens] mem_read(0x%x) = 0x%x%n", a, backend.mem_read(a, 8)[0]);
                } catch (Throwable t) {
                    System.out.printf("[sens] mem_read(0x%x) 失败: %s%n", a, t.getClass().getSimpleName());
                }
            }
            System.out.println("[sens] appBase=0x" + Long.toHexString(rt.appBase())
                    + " entry=0x" + Long.toHexString(f.entry));
            byte[] code = backend.mem_read(f.entry, 1024);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < code.length; i += 4) {
                int w = java.nio.ByteBuffer.wrap(code, i, 4).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt();
                sb.append(String.format("%08x ", w));
            }
            System.out.println("[sens] entry code: " + sb);
            for (long[] rv : new long[][] {{-1, 0}, {26, 0}, {26, 0x1234000}, {26, -2}, {27, 0}, {3, 0}}) {
                CapturedFrame c = new CapturedFrame();
                System.arraycopy(f.regs, 0, c.regs, 0, f.regs.length);
                c.entry = f.entry;
                c.ret = f.ret;
                c.aotInsns = f.aotInsns;
                if (rv[0] >= 0) {
                    c.regs[(int) rv[0]] = rv[1];
                }
                System.out.printf("[sens] 录制现场 x26=0x%x x27=0x%x x19=0x%x x3=0x%x%n",
                        f.regs[26], f.regs[27], f.regs[19], f.regs[3]);
                ReplayResult x = AotDirectEntryExecutor.replay(backend, c, Q3LiveDirectEntryTest.MAX_INSNS);
                System.out.printf("[sens] x%d=0x%x -> ok=%b insns=%d endPc=0x%x ret=0x%x endX0=0x%x error=%s faults=%s%n",
                        rv[0], rv[1], x.ok(), x.insns, x.endPc, f.ret, x.endX0, x.error, x.faults);
                System.out.println("[sens]   开头16条: " + x.head.subList(0, Math.min(16, x.head.size())));
                System.out.println("[sens]   tail: " + x.tail.subList(0, Math.min(14, x.tail.size())));
                System.out.println("[sens]   last: " + x.tail.subList(Math.max(0, x.tail.size() - 4), x.tail.size()));
            }
        }
    }
}
