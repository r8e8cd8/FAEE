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
 * 现场复用 + 参数寄存器改写：验证同一函数"录一次现场，替换参数寄存器即可驱动不同结果"。
 *
 * 诊断发现（见实验记录）：max(3,7) 与 max(10,2) 入口/ret/sp 完全相同，
 * 仅 r2（boxed int 堆对象指针）与 r15 两个寄存器不同 —— 参数完全由这两处携带。
 * 本测试：录制 A=max(3,7) 现场，录制 B=max(10,2) 现场取参数寄存器值，
 * 把 A 现场的 r2/r15 换成 B 的值后回放，期望得到 B 的结果 Smi(10)。
 *
 * 诚实边界：参数对象（r2 指向的 boxed int）是正常调用时分配的，本测试复用同一 VM 内
 * 已分配的对象；不宣称"从零构造参数对象"，只验证现场其余部分（栈/context/THR）可复用、
 * 结果由参数寄存器决定。
 */
public class Q3ArgRewriteTest {

    private static void require(String label, java.nio.file.Path p) {
        assumeTrue(label + " 不在，跳过", Files.exists(p));
    }

    @Test
    public void rewriteArgRegistersReusesCapturedFrame() throws Exception {
        require("vm.json", Q3LiveDirectEntryTest.VM_JSON);
        require("libflutter.so", Q3LiveDirectEntryTest.FLUTTER);
        require("libapp.so", Q3LiveDirectEntryTest.LIBAPP);
        VmOffsets off = VmOffsets.load(Q3LiveDirectEntryTest.VM_JSON);

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.argrewrite", true)) {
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

            final DartVmRuntime.InvokeResult[] a = new DartVmRuntime.InvokeResult[1];
            CapturedFrame fa = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> a[0] = rt.invokeClosureWithArgs("max", 3, 7));
            final DartVmRuntime.InvokeResult[] b = new DartVmRuntime.InvokeResult[1];
            CapturedFrame fb = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> b[0] = rt.invokeClosureWithArgs("max", 10, 2));

            System.out.println("[q3-argrewrite] max(3,7)=" + a[0].toString + " max(10,2)=" + b[0].toString);
            assertEquals("真值 A", "7", a[0].toString);
            assertEquals("真值 B", "10", b[0].toString);
            assertTrue("A 现场有效", fa.valid());
            assertTrue("B 现场有效", fb.valid());
            assertEquals("同一函数入口", fa.entry, fb.entry);
            assertEquals("同一函数 ret", fa.ret, fb.ret);

            // 构造 A 的副本，仅替换参数寄存器 r2 / r15 为 B 的值
            CapturedFrame fc = new CapturedFrame();
            System.arraycopy(fa.regs, 0, fc.regs, 0, fa.regs.length);
            fc.entry = fa.entry;
            fc.ret = fa.ret;
            fc.aotInsns = fa.aotInsns;
            fc.regs[2] = fb.regs[2];
            fc.regs[15] = fb.regs[15];

            ReplayResult r = AotDirectEntryExecutor.replay(backend, fc, Q3LiveDirectEntryTest.MAX_INSNS);
            System.out.println("[q3-argrewrite] rewritten replay=" + r);
            assertTrue("改写参数后回放不得异常/越界: " + r, r.ok());
            assertEquals("必须停在 ret", fc.ret, r.endPc);
            long expectedB = heapBase + (10L << 1);
            System.out.printf("[q3-argrewrite] expectedX0(B)=0x%x actualX0=0x%x%n", expectedB, r.endX0);
            assertEquals("现场复用 + 参数寄存器改写应得到 B 的结果 Smi(10)", expectedB, r.endX0);
        }
    }
}
