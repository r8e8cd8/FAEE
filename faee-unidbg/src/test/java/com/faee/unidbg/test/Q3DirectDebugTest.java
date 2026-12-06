package com.faee.unidbg.test;

import com.faee.unidbg.arm.Arm64Regs;
import com.faee.unidbg.debug.Breakpoint;
import com.faee.unidbg.debug.BreakpointManager;
import com.faee.unidbg.debug.FaeeDebugger;
import com.faee.unidbg.debug.FaeeDebugger.RunOutcome;
import com.faee.unidbg.debug.FaeeDebugger.State;
import com.faee.unidbg.debug.FaeeDebugger.StopReason;
import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.AotDirectEntryExecutor;
import com.faee.unidbg.vm.AotDirectEntryExecutor.CapturedFrame;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Test;

import java.nio.file.Files;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * Q3' 动态调试：脱离 Dart API 的活 VM AOT 现场上，现有 FaeeDebugger 的
 * 断点与单步是否仍然有效——这是"独立模拟执行 + 动态调试"定位的核心承诺。
 *
 * 步骤：录制 max(3,7) 的 AOT 现场 → restore() 只写回寄存器（不执行）→
 * 用 debugger 在入口下断点并 run → 断言 BREAKPOINT 暂停、PC 停在入口、
 * 寄存器现场可读（x26=THR 与录制一致）→ stepInto 单步一条、断言 PC 前进 4。
 *
 * park 设为录制的 AOT ret，避免 run 越过函数在 Dart API 尾段越界。
 */
public class Q3DirectDebugTest {

    @Test
    public void breakpointAndStepOnLiveAotFrame() throws Exception {
        assumeTrue("vm.json 不在，跳过", Files.exists(Q3LiveDirectEntryTest.VM_JSON));
        assumeTrue("libflutter.so 不在，跳过", Files.exists(Q3LiveDirectEntryTest.FLUTTER));
        assumeTrue("libapp.so 不在，跳过", Files.exists(Q3LiveDirectEntryTest.LIBAPP));

        VmOffsets off = VmOffsets.load(Q3LiveDirectEntryTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.direct.debug", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3LiveDirectEntryTest.FLUTTER, Q3LiveDirectEntryTest.LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);

            long appBase = rt.appBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions")
                    + off.isoInstrSz();
            Backend backend = faee.backend();

            final DartVmRuntime.InvokeResult[] normal = new DartVmRuntime.InvokeResult[1];
            CapturedFrame frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> normal[0] = rt.invokeClosureWithArgs("max", 3, 7));
            assertEquals("正常调用真值", "7", normal[0].toString);
            assertTrue("必须录到 AOT 现场", frame.valid());

            // 只恢复现场，不执行（由调试器接管）
            AotDirectEntryExecutor.restore(backend, frame);
            assertEquals("x0 现场已恢复", frame.regs[0], Arm64Regs.readX(backend, 0));
            assertEquals("x26(THR) 现场已恢复", frame.regs[26], Arm64Regs.readX(backend, 26));

            BreakpointManager bps = new BreakpointManager();
            Breakpoint bp = bps.add(frame.entry, "AOT entry breakpoint");
            FaeeDebugger dbg = new FaeeDebugger(backend, bps, addr -> "");
            dbg.attach();
            try {
                RunOutcome hit = dbg.run(frame.entry, frame.ret, 200_000, 10_000);
                System.out.println("[q3-debug] hit=" + hit + " regs=" + dbg.formatRegisters());
                assertEquals("必须是断点暂停", StopReason.BREAKPOINT, hit.reason);
                assertEquals("必须停在 AOT 入口", State.PAUSED, hit.state);
                assertEquals("PC 必须停在断点指令执行前", frame.entry, hit.pc);
                assertEquals("命中的是入口断点", bp, hit.breakpoint);
                assertEquals("断点命中 1 次", 1, bp.hitCount);
                assertEquals("断点处 x26(THR) 与录制现场一致", frame.regs[26], Arm64Regs.readX(backend, 26));

                RunOutcome stepped = dbg.stepInto();
                System.out.println("[q3-debug] stepped=" + stepped);
                assertEquals("单步必须暂停", StopReason.STEP, stepped.reason);
                assertEquals("单步后 PC 前进 4 字节", frame.entry + 4, stepped.pc);
            } finally {
                dbg.detach();
            }
        }
    }
}
