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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/**
 * 冷启动第二步（探针）：Q3FrameDiffTest 发现录到的入口是所有闭包共用的 VM 调用桩，
 * 函数相关寄存器只有 x0(目标代码入口)/x1(函数对象)/x2(参数数组)。
 * 本测试直接检验该推论：用函数 A 的现场当模板，只换入函数 B 的 x0/x1/x2，回放应得到 B 的结果。
 * 另做"清零无关寄存器"变体，缩小冷启动真正需要的寄存器集合。
 */
public class Q3ColdStartProbeTest {

    private static final long MAX_INSNS = Q3LiveDirectEntryTest.MAX_INSNS;

    @Test
    public void ebaySwapFunctionRegisters() throws Exception {
        require(Q3LiveDirectEntryTest.VM_JSON, Q3LiveDirectEntryTest.FLUTTER, Q3LiveDirectEntryTest.LIBAPP);
        VmOffsets off = VmOffsets.load(Q3LiveDirectEntryTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.coldprobe.ebay", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3LiveDirectEntryTest.FLUTTER, Q3LiveDirectEntryTest.LIBAPP, true, false);
            Q3FrameDiffTest.init(rt);
            long[] range = Q3FrameDiffTest.codeRange(rt, off);
            Backend backend = faee.backend();
            long heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            long expected = heapBase + (10L << 1);

            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            CapturedFrame fEmpty = AotDirectEntryExecutor.record(backend, range[0], range[1],
                    () -> res[0] = rt.invokeClosure("_newEmpty"));
            assertNull("_newEmpty 正常调用不能报错", res[0].error);
            CapturedFrame fMax = AotDirectEntryExecutor.record(backend, range[0], range[1],
                    () -> res[0] = rt.invokeClosureWithArgs("max", 10, 2));
            assertEquals("max(10,2) 真值", "10", res[0].toString);
            // 再录一次 _newEmpty，让"最近一次真实调用"也不是 max，排除栈残留恰好来自 max 的可能
            CapturedFrame fEmpty2 = AotDirectEntryExecutor.record(backend, range[0], range[1],
                    () -> res[0] = rt.invokeClosure("_newEmpty"));
            assertNull(res[0].error);
            System.out.printf("[q3-coldprobe] 桩入口: empty=app+0x%x max=app+0x%x empty2=app+0x%x%n",
                    fEmpty.entry - rt.appBase(), fMax.entry - rt.appBase(), fEmpty2.entry - rt.appBase());

            // 基线：max 自己的现场直接回放
            check("基线 max 自身现场", replay(backend, fMax), fMax.ret, expected);

            // 变体 1：_newEmpty 现场 + max 的 x0/x1/x2/x15
            CapturedFrame v1 = copy(fEmpty2);
            v1.regs[0] = fMax.regs[0];
            v1.regs[1] = fMax.regs[1];
            v1.regs[2] = fMax.regs[2];
            v1.regs[15] = fMax.regs[15];
            check("变体1 empty 现场 + max 的 x0/x1/x2/x15", replay(backend, v1), fEmpty2.ret, expected);

            // 变体 2：同上但不换 x15
            CapturedFrame v2 = copy(fEmpty2);
            v2.regs[0] = fMax.regs[0];
            v2.regs[1] = fMax.regs[1];
            v2.regs[2] = fMax.regs[2];
            check("变体2 只换 x0/x1/x2", replay(backend, v2), fEmpty2.ret, expected);

            // 灵敏度：在变体 1 基础上，逐个把其余寄存器清零，看哪些是桩真正需要的
            sensitivity(backend, v1, fEmpty2.ret, expected, "x0");
        }
    }

    @Test
    public void localsendSwapFunctionRegisters() throws Exception {
        require(Q3BusinessFunctionTest.VM_JSON, Q3BusinessFunctionTest.FLUTTER, Q3BusinessFunctionTest.LIBAPP);
        VmOffsets off = VmOffsets.load(Q3BusinessFunctionTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.coldprobe.localsend", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3BusinessFunctionTest.FLUTTER, Q3BusinessFunctionTest.LIBAPP, true, true);
            Q3FrameDiffTest.init(rt);
            long[] range = Q3FrameDiffTest.codeRange(rt, off);
            Backend backend = faee.backend();

            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            CapturedFrame tmpl = AotDirectEntryExecutor.record(backend, range[0], range[1],
                    () -> res[0] = rt.invokeClosureWithArgs("_parseEntry", "feat: add dark mode"));
            assertNull(res[0].error);
            CapturedFrame src = AotDirectEntryExecutor.record(backend, range[0], range[1],
                    () -> res[0] = rt.invokeClosureWithArgs("_parseEntry", "fix(android, ios): mobile crash"));
            assertNull(res[0].error);
            System.out.println("[q3-coldprobe] 31c 正常调用: " + rt.decodeChangelogEntry(res[0]));

            CapturedFrame v1 = copy(tmpl);
            v1.regs[0] = src.regs[0];
            v1.regs[1] = src.regs[1];
            v1.regs[2] = src.regs[2];
            ReplayResult r1 = replay(backend, v1);
            System.out.println("[q3-coldprobe] 变体1(19c 模板 + 31c 的 x0/x1/x2): " + r1);
            if (r1.ok()) {
                System.out.println("[q3-coldprobe]   解码: " + safeDecode(rt, r1.endX0));
            }

            // 基线：31c 自身现场回放。回放会重新分配对象（地址逐次后移），故比较解码内容而非地址
            ReplayResult base = replay(backend, src);
            assertTrue("基线回放必须成功: " + base, base.ok());
            String baseText = safeDecode(rt, base.endX0);
            System.out.println("[q3-coldprobe]   基线解码: " + baseText);
            assertEquals("换入变体应与基线回放解码一致", baseText, safeDecode(rt, r1.endX0));

            // 复杂函数的灵敏度：按解码内容判定（期望 = 基线解码文本）
            StringBuilder sb = new StringBuilder("[q3-coldprobe] 灵敏度(localsend): ");
            for (int r = 3; r <= 29; r++) {
                CapturedFrame c = copy(v1);
                c.regs[r] = 0;
                ReplayResult rz = AotDirectEntryExecutor.replay(backend, c, MAX_INSNS);
                boolean ok = rz.ok() && rz.endPc == v1.ret && baseText.equals(safeDecode(rt, rz.endX0));
                sb.append(String.format("x%d=%s ", r, ok ? "无关" : "必需"));
            }
            System.out.println(sb);
        }
    }

    /** 逐个寄存器清零回放；只打印结论，不Assert（诊断）。 */
    private static void sensitivity(Backend backend, CapturedFrame base, long ret, long expected, String tag) {
        StringBuilder sb = new StringBuilder("[q3-coldprobe] 灵敏度(" + tag + "): ");
        for (int r = 3; r <= 29; r++) {
            CapturedFrame c = copy(base);
            c.regs[r] = 0;
            ReplayResult r1 = AotDirectEntryExecutor.replay(backend, c, MAX_INSNS);
            boolean ok = r1.ok() && r1.endPc == ret && r1.endX0 == expected;
            sb.append(String.format("x%d=%s ", r, ok ? "无关" : "必需"));
        }
        System.out.println(sb);
    }

    private static String safeDecode(DartVmRuntime rt, long tagged) {
        try {
            return rt.decodeChangelogEntryAt(tagged).toString();
        } catch (Throwable t) {
            return "解码失败: " + t;
        }
    }

    private static CapturedFrame copy(CapturedFrame f) {
        CapturedFrame c = new CapturedFrame();
        System.arraycopy(f.regs, 0, c.regs, 0, f.regs.length);
        c.entry = f.entry;
        c.ret = f.ret;
        c.aotInsns = f.aotInsns;
        return c;
    }

    private static ReplayResult replay(Backend backend, CapturedFrame f) {
        ReplayResult r = AotDirectEntryExecutor.replay(backend, f, MAX_INSNS);
        System.out.println("[q3-coldprobe] replay: " + r);
        return r;
    }

    private static void check(String label, ReplayResult r, long ret, long expectedX0) {
        assertTrue(label + " 回放必须成功: " + r, r.ok());
        assertEquals(label + " 必须停在桩的 ret", ret, r.endPc);
        System.out.printf("[q3-coldprobe] %s: endX0=0x%x expected=0x%x%n", label, r.endX0, expectedX0);
        assertEquals(label + " 结果", expectedX0, r.endX0);
    }

    private static boolean contains(int[] a, int v) {
        for (int x : a) {
            if (x == v) {
                return true;
            }
        }
        return false;
    }

    private static void require(Object... paths) {
        for (Object p : paths) {
            assumeTrue("不在，跳过: " + p, Files.exists((java.nio.file.Path) p));
        }
    }
}
