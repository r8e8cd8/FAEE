package com.faee.unidbg.test;

import com.faee.unidbg.arm.Arm64Regs;
import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * Q3' 第 1 步（纯诊断，零副作用）：在已初始化的活 VM 内，录制一次真实
 * Dart_InvokeClosure 调用进入 libapp.so AOT 指令区的入口 PC 与寄存器现场。
 *
 * 目的：证明「Unidbg VM 本身就是真实运行环境，AOT 机器码在其中连续执行」，
 * 并拿到可复用的调用现场（code entry / THR / Dart SP / 参数），为下一步
 * 脱离 Dart API 直接 emu_start(entry) 建立事实基础。
 *
 * 本测试不修改任何堆对象、不跳过任何补丁、不伪造结果；只挂载限址 CodeHook 观察。
 */
public class Q3LiveAotEntryTraceTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.ebay.vm.json", "../flutter-aot-inspector/profiles/ebay-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.ebay.flutter", "../analysis/ebaymotors/lib/arm64-v8a/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.ebay.app", "../analysis/ebaymotors/lib/arm64-v8a/libapp.so"));

    @Test
    public void recordAotEntryInLiveVm() throws Exception {
        assumeTrue("vm.json 不在，跳过: " + VM_JSON, Files.exists(VM_JSON));
        assumeTrue("libflutter.so 不在，跳过: " + FLUTTER, Files.exists(FLUTTER));
        assumeTrue("libapp.so 不在，跳过: " + LIBAPP, Files.exists(LIBAPP));

        VmOffsets off = VmOffsets.load(VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.aot.entry.trace", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            // AOT 指令区窗口：[appBase + vmInstrStart, appBase + isoInstrStart + isoInstrSz)
            long appBase = rt.appBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions")
                    + off.isoInstrSz();

            final List<Long> firstPcs = new ArrayList<>();
            final long[] hitCount = {0};
            final long[] entryRegs = new long[34];  // x0..x30, sp, pc, nzcv
            final boolean[] captured = {false};
            final UnHook[] holder = new UnHook[1];

            Backend backend = faee.backend();
            CodeHook trace = new CodeHook() {
                @Override
                public void onAttach(UnHook unHook) {
                    holder[0] = unHook;
                }

                @Override
                public void hook(Backend b, long address, int size, Object user) {
                    hitCount[0]++;
                    if (firstPcs.size() < 12) {
                        firstPcs.add(address);
                    }
                    if (!captured[0]) {
                        captured[0] = true;
                        for (int i = 0; i <= 30; i++) {
                            entryRegs[i] = Arm64Regs.readX(b, i);
                        }
                        entryRegs[31] = Arm64Regs.readSp(b);
                        entryRegs[32] = address;
                        entryRegs[33] = Arm64Regs.readNzcv(b);
                    }
                }

                @Override
                public void detach() {
                }
            };
            // 限址 hook：只在 AOT 代码窗口内回调，避免拖慢 VM 初始化与 Dart API 主体。
            backend.hook_add_new(trace, codeStart, codeEnd, null);

            DartVmRuntime.InvokeResult res;
            try {
                res = rt.invokeClosureWithArgs("max", 3, 7);
            } finally {
                if (holder[0] != null) {
                    holder[0].unhook();
                }
            }

            System.out.println("[q3-trace] code window 0x" + Long.toHexString(codeStart)
                    + " .. 0x" + Long.toHexString(codeEnd));
            System.out.println("[q3-trace] AOT hits=" + hitCount[0]
                    + " firstPcs=" + firstPcs.stream()
                            .map(v -> "0x" + Long.toHexString(v)).collect(java.util.stream.Collectors.toList()));
            System.out.println("[q3-trace] invoke result=" + res);
            if (captured[0]) {
                StringBuilder sb = new StringBuilder("[q3-trace] entry regs:");
                for (int i = 0; i <= 30; i++) {
                    sb.append(" x").append(i).append("=0x")
                            .append(Long.toHexString(entryRegs[i]));
                }
                sb.append(" sp=0x").append(Long.toHexString(entryRegs[31]))
                        .append(" pc=0x").append(Long.toHexString(entryRegs[32]));
                System.out.println(sb);
            }

            assertNotNull(res);
            assertNull("真实调用不能报错: " + res.error, res.error);
            assertEquals("max(3,7) 真值", "7", res.toString);
            assertTrue("活 VM 内必须真实执行过 AOT 机器码（Q3' 前提）: hits=" + hitCount[0],
                    hitCount[0] > 0);
        }
    }
}
