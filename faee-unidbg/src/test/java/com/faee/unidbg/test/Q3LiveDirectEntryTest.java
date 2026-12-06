package com.faee.unidbg.test;

import com.faee.unidbg.arm.Arm64Regs;
import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.UnHook;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * Q3' 决定性实验：在已初始化的活 Unidbg VM 内，脱离 Dart API 直接执行 AOT 机器码。
 *
 * 步骤：
 *  1) 正常调用一次 max(3,7)，用限址 CodeHook 录制进入 libapp AOT 指令区的
 *     第一条 PC、全部寄存器现场（x0..x30 / sp / nzcv）和最后一条 AOT 指令 PC。
 *  2) 卸载 hook，把录制的寄存器原样写回，直接 backend.emu_start(entryPC, 0, 0, maxInsns)
 *     —— 不调用任何 Dart_* API；用 CodeHook 在 AOT 自身 ret 之前 emu_stop()，
 *     避免 emu_start 的 until 只在翻译块边界检查而越界进入 Dart API 尾段。
 *  3) 断言无未映射访问、停在 ret、X0 等于运行期 reserve 推出的 compressed Smi 结果。
 *
 * 这是「活 VM 内存状态足以让真实 AOT 机器码连续执行」的直接验证，
 * 不需要真机 dump、不需要 SnapshotMemoryMapper、不需要重建 VM。
 *
 * 纪律：失败如实记录，不伪造结果；录制 hook 只读不改执行语义。
 */
public class Q3LiveDirectEntryTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.ebay.vm.json", "../flutter-aot-inspector/profiles/ebay-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.ebay.flutter", "../analysis/ebaymotors/lib/arm64-v8a/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.ebay.app", "../analysis/ebaymotors/lib/arm64-v8a/libapp.so"));
    private static final long MAX_INSNS = 200_000L;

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

            final long[] regs = new long[34];
            final boolean[] captured = {false};
            final long[] firstPc = {0}, lastPc = {0}, lastX0 = {0};
            final long[] hits = {0};
            final UnHook[] holder = new UnHook[1];

            Backend backend = faee.backend();
            CodeHook trace = new CodeHook() {
                @Override
                public void onAttach(UnHook unHook) {
                    holder[0] = unHook;
                }

                @Override
                public void hook(Backend b, long address, int size, Object user) {
                    hits[0]++;
                    lastPc[0] = address;
                    lastX0[0] = Arm64Regs.readX(b, 0);
                    if (!captured[0]) {
                        captured[0] = true;
                        firstPc[0] = address;
                        for (int i = 0; i <= 30; i++) {
                            regs[i] = Arm64Regs.readX(b, i);
                        }
                        regs[31] = Arm64Regs.readSp(b);
                        regs[32] = address;
                        regs[33] = Arm64Regs.readNzcv(b);
                    }
                }

                @Override
                public void detach() {
                }
            };
            backend.hook_add_new(trace, codeStart, codeEnd, null);

            DartVmRuntime.InvokeResult normal;
            try {
                normal = rt.invokeClosureWithArgs("max", 3, 7);
            } finally {
                if (holder[0] != null) {
                    holder[0].unhook();
                }
            }

            System.out.println("[q3-direct] normal=" + normal);
            System.out.printf("[q3-direct] recorded AOT hits=%d firstPc=0x%x lastPc=0x%x lastX0=0x%x%n",
                    hits[0], firstPc[0], lastPc[0], lastX0[0]);
            assertNull("正常调用不能报错: " + normal.error, normal.error);
            assertEquals("正常调用真值", "7", normal.toString);
            assertTrue("必须录到 AOT 入口", captured[0] && hits[0] > 0);

            long entry = firstPc[0];
            long until = regs[30];   // LR：录制时 Dart_InvokeClosure 内部的返回地址
            long park = lastPc[0];   // AOT 函数自身的 ret；停在 ret 之前，不进入 Dart API 尾段

            // ---- 脱离 Dart API：恢复现场后直接执行 AOT 机器码 ----
            for (int i = 0; i <= 30; i++) {
                Arm64Regs.writeX(backend, i, regs[i]);
            }
            backend.reg_write(Arm64Const.UC_ARM64_REG_SP, regs[31]);
            backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, regs[33]);

            final List<String> faults = new ArrayList<>();
            final List<String> replayTail = new ArrayList<>();
            final long[] stopSeen = {0};
            final UnHook[] faultHolder = new UnHook[1];
            final UnHook[] tailHolder = new UnHook[1];
            // emu_start 的 until 只按翻译块边界检查，会在返回地址所在 TB 内继续越界执行；
            // 指令级 Hook 在 PC==until 时 emu_stop()，才能精确到「AOT 返回瞬间」。
            CodeHook tailHook = new CodeHook() {
                @Override
                public void onAttach(UnHook unHook) {
                    tailHolder[0] = unHook;
                }

                @Override
                public void hook(Backend b, long address, int size, Object user) {
                    if (replayTail.size() >= 32) {
                        replayTail.remove(0);
                    }
                    replayTail.add(String.format("0x%x x20=0x%x sp=0x%x",
                            address, Arm64Regs.readX(b, 20), Arm64Regs.readSp(b)));
                    if (address == park) {
                        stopSeen[0]++;
                        b.emu_stop();
                    }
                }

                @Override
                public void detach() {
                }
            };
            backend.hook_add_new(tailHook, 1, Long.MAX_VALUE, null);

            EventMemHook faultHook = new EventMemHook() {
                @Override
                public void onAttach(UnHook unHook) {
                    faultHolder[0] = unHook;
                }

                @Override
                public boolean hook(Backend b, long address, int size, long value,
                                    Object user, UnmappedType type) {
                    faults.add(String.format("%s addr=0x%x size=%d value=0x%x pc=0x%x x0=0x%x x20=0x%x sp=0x%x",
                            type, address, size, value, Arm64Regs.readPc(b),
                            Arm64Regs.readX(b, 0), Arm64Regs.readX(b, 20), Arm64Regs.readSp(b)));
                    return false;
                }

                @Override
                public void detach() {
                }
            };
            backend.hook_add_new(faultHook,
                    UnicornConst.UC_HOOK_MEM_READ_UNMAPPED
                            | UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED
                            | UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED, null);

            String emuError = null;
            try {
                backend.emu_start(entry, 0, 0, MAX_INSNS);
            } catch (BackendException e) {
                emuError = e.getMessage();
            } catch (Throwable t) {
                emuError = t.getClass().getSimpleName() + ": " + t.getMessage();
            } finally {
                if (tailHolder[0] != null) {
                    tailHolder[0].unhook();
                }
                if (faultHolder[0] != null) {
                    faultHolder[0].unhook();
                }
            }
            System.out.println("[q3-direct] unmapped faults=" + faults);
            System.out.println("[q3-direct] stopHook seen ret=" + stopSeen[0]);
            System.out.println("[q3-direct] replay tail PCs=" + replayTail);

            long endPc = backend.reg_read(Arm64Const.UC_ARM64_REG_PC).longValue();
            long endX0 = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
            System.out.printf("[q3-direct] replay emu_start(0x%x .. ret@0x%x, LR=0x%x) endPc=0x%x endX0=0x%x error=%s%n",
                    entry, park, until, endPc, endX0, emuError);
            long reserve = faee.largeMmapHandler().lastAddr();
            long heapBase = reserve & 0xFFFFFFFF00000000L;
            long expectedSmi = heapBase + (((long) Integer.parseInt(normal.toString)) << 1);
            System.out.printf("[q3-direct] replay reachedPark=%b x0MatchesSmiResult=%b expectedX0=0x%x%n",
                    endPc == park, endX0 == expectedSmi, expectedSmi);

            assertNull("直接 emu_start 不得抛异常: " + emuError + " faults=" + faults, emuError);
            assertTrue("必须命中 AOT ret 停靠点", stopSeen[0] > 0);
            assertEquals("AOT 机器码必须连续执行到自身 ret 之前", park, endPc);
            assertEquals("直接执行到 ret 时的 X0 必须是 Dart Smi 结果", expectedSmi, endX0);
        }
    }
}
