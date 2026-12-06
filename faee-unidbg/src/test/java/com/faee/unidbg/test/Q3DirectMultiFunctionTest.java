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
 * Q3' 通用性验证：同一执行器在不同参数、不同返回类型的函数上都能
 * 脱离 Dart API 直接执行 AOT 机器码。
 *
 * 不用真机 dump、不用 SnapshotMemoryMapper；每个函数都走
 * 「正常调用录现场 → 写回现场 → emu_start 到 ret」同一条路径。
 * 业务语义只对 max 做 Smi 解码；_newEmpty 返回对象，只做结构性断言。
 */
public class Q3DirectMultiFunctionTest {

    @Test
    public void replaySeveralFunctionsInSameLiveVm() throws Exception {
        assumeTrue("vm.json 不在，跳过", Files.exists(Q3LiveDirectEntryTest.VM_JSON));
        assumeTrue("libflutter.so 不在，跳过", Files.exists(Q3LiveDirectEntryTest.FLUTTER));
        assumeTrue("libapp.so 不在，跳过", Files.exists(Q3LiveDirectEntryTest.LIBAPP));

        VmOffsets off = VmOffsets.load(Q3LiveDirectEntryTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.direct.multi", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3LiveDirectEntryTest.FLUTTER, Q3LiveDirectEntryTest.LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            assertTrue("关卡 A 必须真实通过", gate.passed);

            long appBase = rt.appBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions")
                    + off.isoInstrSz();
            long heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            Backend backend = faee.backend();

            // 1) 不同参数：max(10,2) 必须返回 Smi(10)
            final long[] replayX0 = new long[1];
            DartVmRuntime.InvokeResult max = replayMax(backend, codeStart, codeEnd, rt, 10, 2, replayX0);
            assertEquals("max(10,2) 正常调用真值", "10", max.toString);
            long expected = heapBase + (10L << 1);
            assertEquals("max(10,2) 的 Smi 结果", expected, replayX0[0]);

            // 2) 不同返回类型：_newEmpty 返回对象，结构与现场一致
            final DartVmRuntime.InvokeResult[] empty = new DartVmRuntime.InvokeResult[1];
            CapturedFrame frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> empty[0] = rt.invokeClosure("_newEmpty"));
            assertNull("_newEmpty 正常调用不能报错: " + empty[0].error, empty[0].error);
            assertTrue("_newEmpty 必须录到 AOT 现场", frame.valid());
            ReplayResult r = AotDirectEntryExecutor.replay(backend, frame, Q3LiveDirectEntryTest.MAX_INSNS);
            System.out.printf("[q3-multi] _newEmpty frame=%s replay=%s%n", frame, r);
            assertTrue("直接回放不得异常/越界: " + r, r.ok());
            assertEquals("必须停在录制的 ret", frame.ret, r.endPc);
            // 注意：录制 hook 在 ret 指令执行前读到 retX0，emu_stop 后读到的 endX0 是
            // 该指令执行完的结果，两者不同，不能用 retX0 做断言基线；这里只做结构校验。
            assertNotEquals("对象返回值不能为 0", 0L, r.endX0);
        }
    }

    private static DartVmRuntime.InvokeResult replayMax(Backend backend, long codeStart, long codeEnd,
                                                        DartVmRuntime rt, int a, int b, long[] outX0) throws Exception {
        final DartVmRuntime.InvokeResult[] normal = new DartVmRuntime.InvokeResult[1];
        CapturedFrame frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                () -> normal[0] = rt.invokeClosureWithArgs("max", a, b));
        assertNull("max 正常调用不能报错: " + normal[0].error, normal[0].error);
        assertTrue("必须录到 AOT 现场", frame.valid());
        ReplayResult r = AotDirectEntryExecutor.replay(backend, frame, Q3LiveDirectEntryTest.MAX_INSNS);
        System.out.printf("[q3-multi] max(%d,%d) frame=%s replay=%s retX0=0x%x%n",
                a, b, frame, r, frame.retX0);
        assertTrue("直接回放不得异常/越界: " + r, r.ok());
        assertEquals("必须停在录制的 ret", frame.ret, r.endPc);
        outX0[0] = r.endX0;
        return normal[0];
    }
}
