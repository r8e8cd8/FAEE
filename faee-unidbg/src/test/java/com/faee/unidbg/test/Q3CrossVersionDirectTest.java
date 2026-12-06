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
 * Q3' 跨版本验证：同一 AotDirectEntryExecutor 在 BilldDesk 3.10.8
 * （Dart initialize params version=9，与 eBay 3.6.2 的 8 不同）上：
 *  1) 独立 VM 关卡 A 真实通过；
 *  2) 正常调用 identityHashCode(3) 录制 AOT 现场（单 Object 参数，int 可传入）；
 *  3) 脱离 Dart API 直接回放，无未映射、停在 ret、X0 非空。
 *
 * 注意：billd 的 max 闭包是 double 签名（int 实参触发
 * "int is not a subtype of double"，profile 无 Dart_NewDouble），
 * 且堆中无 _newEmpty 闭包，故本版本用 identityHashCode 做跨版本验证，
 * 不包装成"max/_newEmpty 也跨版本通过"。
 * 若关卡 A 或闭包发现不过，测试按真实失败记录（不伪造）；
 * SO 二进制不入库，缺文件时跳过。
 */
public class Q3CrossVersionDirectTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.billd.vm.json", "../flutter-aot-inspector/profiles/billd-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.billd.flutter", "../analysis/billd/lib/arm64-v8a/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.billd.app", "../analysis/billd/lib/arm64-v8a/libapp.so"));
    private static final long MAX_INSNS = 200_000L;

    @Test
    public void directAotEntryOnSecondDartVersion() throws Exception {
        assumeTrue("vm.json 不在，跳过: " + VM_JSON, Files.exists(VM_JSON));
        assumeTrue("libflutter.so 不在，跳过: " + FLUTTER, Files.exists(FLUTTER));
        assumeTrue("libapp.so 不在，跳过: " + LIBAPP, Files.exists(LIBAPP));

        VmOffsets off = VmOffsets.load(VM_JSON);
        assertEquals("billd 必须用 version=9", 9, off.initializeParamsVersion());

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.crossversion.billd", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue("Dart_Initialize 指纹必须一致", rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.println("[q3-cross] billd 关卡 A: " + gate);
            assertTrue("billd 关卡 A 必须真实通过: " + gate, gate.passed);

            long appBase = rt.appBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions")
                    + off.isoInstrSz();

            Backend backend = faee.backend();
            final DartVmRuntime.InvokeResult[] normal = new DartVmRuntime.InvokeResult[1];
            CapturedFrame frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> normal[0] = rt.invokeClosureWithArgs("identityHashCode", 3));
            System.out.println("[q3-cross] normal=" + normal[0]);
            assertNull("billd identityHashCode 正常调用不能报错: "
                    + (normal[0] == null ? null : normal[0].error),
                    normal[0] == null ? "null result" : normal[0].error);
            assertNotNull("identityHashCode 必须返回可解码的整数", normal[0].toString);
            assertTrue("必须录到 AOT 现场", frame.valid());

            ReplayResult r = AotDirectEntryExecutor.replay(backend, frame, MAX_INSNS);
            System.out.printf("[q3-cross] frame=%s replay=%s%n", frame, r);

            assertTrue("直接回放不得异常/越界: " + r, r.ok());
            assertEquals("必须停在录制的 ret", frame.ret, r.endPc);
            // identityHashCode 返回立即数 Smi（非堆对象），raw X0 = value<<1，
            // 与正常调用 Dart_ToString 解码出的整数严格一致。
            long expectedSmi = Long.parseLong(normal[0].toString) << 1;
            assertEquals("X0 必须是 identityHashCode 的 Smi 编码", expectedSmi, r.endX0);
        }
    }
}
