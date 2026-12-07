package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.AotDirectEntryExecutor;
import com.faee.unidbg.vm.AotDirectEntryExecutor.CapturedFrame;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Test;

import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/**
 * 冷启动第一步（诊断，不是能力验收）：同一活 VM 内录制多次 AOT 入口现场，
 * 把每个寄存器与入口栈上方的栈字分成四类：
 *   G 全局不变（所有现场相同） / F 函数相关 / A 参数相关 / R 每次都变。
 * 只有 F/A/R 才是冷启动需要"从静态信息构造"的部分。
 *
 * 栈在 record 返回后读取（不在 Hook 内做大读，见实验记录 Q3 §三），
 * 位于入口 sp 之上（调用方已压入的参数帧），API 尾段可能复用其中部分槽位，如实打印不作结论依据之外的假设。
 */
public class Q3FrameDiffTest {

    private static final int STACK_WORDS = 48;

    static final class Sample {
        final String label;
        final CapturedFrame frame;
        final long[] stack;

        Sample(String label, CapturedFrame frame, long[] stack) {
            this.label = label;
            this.frame = frame;
            this.stack = stack;
        }
    }

    @Test
    public void diffFramesEbay() throws Exception {
        require(Q3LiveDirectEntryTest.VM_JSON, Q3LiveDirectEntryTest.FLUTTER, Q3LiveDirectEntryTest.LIBAPP);
        VmOffsets off = VmOffsets.load(Q3LiveDirectEntryTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.framediff.ebay", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3LiveDirectEntryTest.FLUTTER, Q3LiveDirectEntryTest.LIBAPP, true, false);
            init(rt);
            long[] range = codeRange(rt, off);
            Backend backend = faee.backend();
            List<Sample> samples = new ArrayList<>();
            samples.add(record(backend, range[0], range[1], "max(3,7)#1", () -> rt.invokeClosureWithArgs("max", 3, 7)));
            samples.add(record(backend, range[0], range[1], "max(3,7)#2", () -> rt.invokeClosureWithArgs("max", 3, 7)));
            samples.add(record(backend, range[0], range[1], "max(10,2)", () -> rt.invokeClosureWithArgs("max", 10, 2)));
            samples.add(record(backend, range[0], range[1], "_newEmpty", () -> rt.invokeClosure("_newEmpty")));
            report("eBay", rt, backend, faee, samples);
        }
    }

    @Test
    public void diffFramesLocalsend() throws Exception {
        require(Q3BusinessFunctionTest.VM_JSON, Q3BusinessFunctionTest.FLUTTER, Q3BusinessFunctionTest.LIBAPP);
        VmOffsets off = VmOffsets.load(Q3BusinessFunctionTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.framediff.localsend", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3BusinessFunctionTest.FLUTTER, Q3BusinessFunctionTest.LIBAPP, true, true);
            init(rt);
            long[] range = codeRange(rt, off);
            Backend backend = faee.backend();
            List<Sample> samples = new ArrayList<>();
            samples.add(record(backend, range[0], range[1], "parse(19c)#1",
                    () -> rt.invokeClosureWithArgs("_parseEntry", "feat: add dark mode")));
            samples.add(record(backend, range[0], range[1], "parse(19c)#2",
                    () -> rt.invokeClosureWithArgs("_parseEntry", "feat: add dark mode")));
            samples.add(record(backend, range[0], range[1], "parse(31c)",
                    () -> rt.invokeClosureWithArgs("_parseEntry", "fix(android, ios): mobile crash")));
            report("localsend", rt, backend, faee, samples);
        }
    }

    static void init(DartVmRuntime rt) throws Exception {
        rt.verifyBinaries();
        rt.loadLibraries();
        assertTrue(rt.verifyInitFingerprint());
        rt.patchFlags();
        assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);
    }

    static long[] codeRange(DartVmRuntime rt, VmOffsets off) {
        long appBase = rt.appBase();
        return new long[] {
                appBase + off.snapshot("_kDartVmSnapshotInstructions"),
                appBase + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz() };
    }

    private static void report(String tag, DartVmRuntime rt, Backend backend, FaeeEmulator faee,
                               List<Sample> samples) {
        long appBase = rt.appBase();
        long heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
        StringBuilder out = new StringBuilder();
        out.append(String.format("[q3-framediff] ===== %s heapBase=0x%x =====%n", tag, heapBase));
        for (Sample s : samples) {
            CapturedFrame f = s.frame;
            out.append(String.format("[q3-framediff] %-12s entry=app+0x%x ret=app+0x%x insns=%d sp=0x%x%n",
                    s.label, f.entry - appBase, f.ret - appBase, f.aotInsns, f.regs[31]));
        }

        String[] names = new String[34];
        for (int i = 0; i < 31; i++) {
            names[i] = "x" + i;
        }
        names[30] = "x30(LR)";
        names[31] = "sp";
        names[33] = "nzcv";
        out.append("[q3-framediff] ---- registers (G=全局不变 F=函数相关 A=参数相关 R=每次都变) ----");
        for (int r = 0; r < 34; r++) {
            if (r == 32) {
                continue; // entryPc 即函数入口，必然函数相关
            }
            boolean allSame = true;
            for (Sample s : samples) {
                allSame &= s.frame.regs[r] == samples.get(0).frame.regs[r];
            }
            String cls;
            if (allSame) {
                cls = "G";
            } else if (samples.get(0).frame.regs[r] != samples.get(1).frame.regs[r]) {
                cls = "R";
            } else if (samples.get(0).frame.regs[r] != samples.get(2).frame.regs[r]) {
                cls = "A"; // 同函数换参数就变（也可能同时函数相关）
            } else {
                cls = "F";
            }
            StringBuilder vals = new StringBuilder();
            for (Sample s : samples) {
                vals.append(String.format("%s=0x%x ", s.label, s.frame.regs[r]));
            }
            out.append(String.format("[q3-framediff] %-3s %-8s %s%n", cls, names[r], vals));
        }

        out.append("[q3-framediff] ---- stack words at entry sp ([sp + 8*i]) ----");
        for (int w = 0; w < STACK_WORDS; w++) {
            StringBuilder vals = new StringBuilder();
            for (Sample s : samples) {
                vals.append(String.format("0x%x ", s.stack[w]));
            }
            out.append(String.format("[q3-framediff] sp+0x%03x: %s%n", w * 8, vals));
        }
        System.out.print(out);
    }

    private static Sample record(Backend backend, long codeStart, long codeEnd, String label,
                                 AotDirectEntryExecutor.Action action) throws Exception {
        CapturedFrame frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd, action);
        assertTrue("现场必须有效: " + label + " " + frame, frame.valid());
        long[] stack = new long[STACK_WORDS];
        for (int w = 0; w < STACK_WORDS; w++) {
            byte[] b = backend.mem_read(frame.regs[31] + 8L * w, 8);
            long v = 0;
            for (int k = 7; k >= 0; k--) {
                v = (v << 8) | (b[k] & 0xffL);
            }
            stack[w] = v;
        }
        return new Sample(label, frame, stack);
    }

    private static void require(Object... pairs) {
        for (Object p : pairs) {
            if (p instanceof java.nio.file.Path) {
                assumeTrue("不在，跳过: " + p, Files.exists((java.nio.file.Path) p));
            }
        }
    }
}
