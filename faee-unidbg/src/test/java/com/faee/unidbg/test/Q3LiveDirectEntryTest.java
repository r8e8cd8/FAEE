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
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * Q3' 决定性实验：在已初始化的活 Unidbg VM 内，脱离 Dart API 直接执行 AOT 机器码。
 *
 * 录制/回放能力已固化为 {@link AotDirectEntryExecutor}（主代码）；本测试验证该通用执行器：
 *  1) 正常调用一次 max(3,7)，录制进入 libapp AOT 指令区的入口 PC、ret PC 与寄存器现场；
 *  2) 写回现场后直接 emu_start —— 不调用任何 Dart_* API；
 *  3) 断言无未映射访问、停在自身 ret、X0 等于运行期 reserve 推出的 compressed Smi 结果。
 *
 * 这是「活 VM 内存状态足以让真实 AOT 机器码连续执行」的直接验证，
 * 不需要真机 dump、不需要 SnapshotMemoryMapper、不需要重建 VM。
 */
public class Q3LiveDirectEntryTest {

    static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.ebay.vm.json", "../flutter-aot-inspector/profiles/ebay-arm64.vm.json"));
    static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.ebay.flutter", "../analysis/ebaymotors/lib/arm64-v8a/libflutter.so"));
    static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.ebay.app", "../analysis/ebaymotors/lib/arm64-v8a/libapp.so"));
    static final long MAX_INSNS = 200_000L;

    @Test
    public void directJumpAotEntryWithoutDartApi() throws Exception {
        assumeTrue("vm.json 不在，跳过: " + VM_JSON, Files.exists(VM_JSON));
        assumeTrue("libflutter.so 不在，跳过: " + FLUTTER, Files.exists(FLUTTER));
        assumeTrue("libapp.so 不在，跳过: " + LIBAPP, Files.exists(LIBAPP));

        VmOffsets off = VmOffsets.load(VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.live.direct.entry", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            long appBase = rt.appBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions")
                    + off.isoInstrSz();

            Backend backend = faee.backend();
            final DartVmRuntime.InvokeResult[] normal = new DartVmRuntime.InvokeResult[1];
            CapturedFrame frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> normal[0] = rt.invokeClosureWithArgs("max", 3, 7));

            System.out.println("[q3-direct] frame=" + frame);
            assertNull("正常调用不能报错: " + (normal[0] == null ? null : normal[0].error),
                    normal[0] == null ? "null result" : normal[0].error);
            assertEquals("正常调用真值", "7", normal[0].toString);
            assertTrue("必须录到 AOT 入口", frame.valid());

            ReplayResult result = AotDirectEntryExecutor.replay(backend, frame, MAX_INSNS);
            System.out.println("[q3-direct] replay=" + result);
            System.out.println("[q3-direct] tail=" + result.tail);

            long reserve = faee.largeMmapHandler().lastAddr();
            long heapBase = reserve & 0xFFFFFFFF00000000L;
            long expectedSmi = heapBase + (((long) Integer.parseInt(normal[0].toString)) << 1);
            System.out.printf("[q3-direct] expectedX0=0x%x heapBase=0x%x%n", expectedSmi, heapBase);

            assertTrue("直接回放必须无异常、无未映射访问且停在 ret: " + result, result.ok());
            assertEquals("必须精确停在录制的 AOT ret", frame.ret, result.endPc);
            assertEquals("X0 必须是 Dart Smi 结果", expectedSmi, result.endX0);
        }
    }
}
