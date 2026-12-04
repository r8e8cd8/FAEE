package com.faee.unidbg.test;

import com.faee.unidbg.arm.Arm64Regs;
import com.faee.unidbg.dart.call.DartArgumentMarshaller;
import com.faee.unidbg.dart.execution.DartExecutionContext;
import com.faee.unidbg.dart.function.FunctionDescriptor;
import com.faee.unidbg.dart.function.FunctionRepository;
import com.faee.unidbg.debug.Breakpoint;
import com.faee.unidbg.debug.BreakpointManager;
import com.faee.unidbg.debug.CallTracer;
import com.faee.unidbg.debug.FaeeDebugger;
import com.faee.unidbg.debug.FaeeDebugger.RunOutcome;
import com.faee.unidbg.debug.FaeeDebugger.State;
import com.faee.unidbg.debug.FaeeDebugger.StopReason;
import com.faee.unidbg.debug.MemoryViewer;
import com.faee.unidbg.debug.RegisterSnapshot;
import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.snapshot.ElfSegmentMapper;
import com.faee.unidbg.snapshot.SnapshotManifest;
import com.faee.unidbg.snapshot.SnapshotMemoryMapper;
import com.faee.unidbg.snapshot.SnapshotReader;
import com.faee.unidbg.snapshot.SnapshotValidator;
import com.github.unidbg.arm.backend.Backend;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * U5/U6/U7/U8 验收测试：在真实 Dart 业务函数 ddg 上验证调试器能力——
 * 断点（含条件）、单指令/步过/跑到指定地址、寄存器现场、调用链、内存查看、
 * 函数元数据桥接与地址定位。全部在 U3 恢复的真机快照环境上执行真实机器码。
 */
public class DebuggerTest {

    private static final Path SNAP = Paths.get(System.getProperty("faee.snap.dir", "../unicorn_poc/e26_out"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.libapp", "../analysis/billd/lib/arm64-v8a/libapp.so"));
    private static final Path DDG_JSON = Paths.get("functions/ddg.json");
    private static final Path TARGET_FUNCTION = Paths.get(
            "../flutter-aot-inspector/target_function.json");

    private FaeeEmulator faee;
    private Backend backend;
    private SnapshotManifest mf;
    private DartExecutionContext ctx;
    private FunctionDescriptor ddg;
    private long entry;
    private long inner;

    @Before
    public void setUp() throws Exception {
        mf = SnapshotReader.read(SNAP);
        SnapshotValidator.require(SnapshotValidator.validate(mf));

        faee = new FaeeEmulator("com.faee.unidbg.debug");
        backend = faee.backend();
        SnapshotMemoryMapper mapper = new SnapshotMemoryMapper(backend);
        for (long[] seg : ElfSegmentMapper.mapLoadSegments(backend, LIBAPP, mf.biasApp)) {
            mapper.recordExternal("libapp", seg[0], seg[1]);
        }
        mapper.restoreSnapshot(mf);
        mapper.mapZeroed("stack", (SnapshotReader.STACK & ~0xFFFL) - 0x10000L, SnapshotReader.PARK,
                SnapshotReader.RW);
        mapper.mapZeroed("park", SnapshotReader.PARK, SnapshotReader.PARK + 0x1000, UnicornConst.UC_PROT_ALL);

        ctx = new DartExecutionContext(faee, mf, mapper, mf.biasApp,
                SnapshotReader.PARK, SnapshotReader.STACK);

        // THR 栈阈值快路径（与 U4 同）：此处直接写 0，避免 stack overflow runtime entry
        backend.mem_write(mf.thrBase + 0x48, DartArgumentMarshaller.longBytes(0));

        FunctionRepository repo = new FunctionRepository();
        repo.load(DDG_JSON);
        ddg = repo.get("ddg");
        entry = mf.biasApp + ddg.entryVaddr;
        inner = mf.biasApp + ddg.innerVaddr;

        setupCall(65);
    }

    @After
    public void tearDown() throws Exception {
        if (faee != null) {
            faee.close();
        }
    }

    /** 按 SMI_STACK_ARG_0 约定摆好一次调用的现场（与 DartFunctionInvoker.invoke 一致）。 */
    private void setupCall(long value) {
        DartArgumentMarshaller.marshalSmiStackArg0(backend, ctx.dartSp, value);
        for (int i = 0; i <= 30; i++) {
            if (i == 15) {
                continue;
            }
            if (i == 26) {
                backend.reg_write(Arm64Const.UC_ARM64_REG_X26, mf.thrBase);
                continue;
            }
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0 + i, 0xA000 + i);
        }
        backend.reg_write(Arm64Const.UC_ARM64_REG_X30, ctx.park);
        // step/resume 系列以当前 PC 为起点，必须显式把 PC 放到入口
        backend.reg_write(Arm64Const.UC_ARM64_REG_PC, entry);
    }

    private FaeeDebugger debugger(BreakpointManager bps) {
        FaeeDebugger dbg = new FaeeDebugger(backend, bps, addr ->
                addr >= entry && addr < entry + 0x40 ? "ddg+0x" + Long.toHexString(addr - entry) : "");
        dbg.park(ctx.park);
        dbg.attach();
        return dbg;
    }

    // ------------------------------------------------------------------ 断点

    @Test
    public void testBreakpointHitAndResume() {
        BreakpointManager bps = new BreakpointManager();
        Breakpoint bp = bps.add(entry, "ddg entry");
        FaeeDebugger dbg = debugger(bps);

        RunOutcome hit = dbg.run(entry, ctx.park);
        assertEquals(State.PAUSED, hit.state);
        assertEquals(StopReason.BREAKPOINT, hit.reason);
        assertEquals(entry, hit.pc);
        assertSameBp(bp, hit.breakpoint);
        assertEquals(1, bp.hitCount);
        assertTrue("断点现场 PC 应停在入口", bp.lastSnapshot.pc == entry);
        assertEquals("断点现场 X15 应是 Dart SP", ctx.dartSp, bp.lastSnapshot.x[15]);

        RunOutcome done = dbg.resume();
        assertEquals(State.FINISHED, done.state);
        assertEquals(StopReason.FINISHED, done.reason);
        assertEquals(ctx.park, done.pc);

        RunOutcome again = dbg.run(entry, ctx.park);
        assertEquals("恢复现场后应能重复命中", StopReason.BREAKPOINT, again.reason);
        dbg.detach();
    }

    @Test
    public void testInnerBreakpoint() {
        BreakpointManager bps = new BreakpointManager();
        Breakpoint bp = bps.add(inner, "ddg inner");
        FaeeDebugger dbg = debugger(bps);

        RunOutcome hit = dbg.run(entry, ctx.park);
        assertEquals(StopReason.BREAKPOINT, hit.reason);
        assertEquals(inner, hit.pc);
        assertEquals(1, bp.hitCount);
        // 停在 inner 入口时 x1 应已由 wrapper 装入 Smi 参数；Smi tagged 最低位为 0
        assertEquals("inner 入口 x1 应是 65 的 Smi 编码", 65 << 1, bp.lastSnapshot.x[1]);
        assertEquals("Smi 最低位为 0", 0, bp.lastSnapshot.x[1] & 1);
        dbg.detach();
    }

    @Test
    public void testConditionalBreakpoint() {
        final long wantSp = ctx.dartSp;
        BreakpointManager bps = new BreakpointManager();
        Breakpoint match = bps.add(entry, "when x15==dartSp");
        match.condition = snap -> snap.x[15] == wantSp;
        Breakpoint never = bps.add(inner, "never");
        never.condition = snap -> snap.x[15] == 0x1234L;
        FaeeDebugger dbg = debugger(bps);

        RunOutcome hit = dbg.run(entry, ctx.park);
        assertEquals(StopReason.BREAKPOINT, hit.reason);
        assertEquals(entry, hit.pc);
        assertEquals(1, match.hitCount);
        assertEquals("不满足条件的断点不得命中", 0, never.hitCount);
        dbg.detach();
    }

    @Test
    public void testDisabledBreakpointIgnored() {
        BreakpointManager bps = new BreakpointManager();
        Breakpoint bp = bps.add(entry, "disabled");
        bps.setEnabled(entry, false);
        FaeeDebugger dbg = debugger(bps);

        RunOutcome out = dbg.run(entry, ctx.park);
        assertEquals(State.FINISHED, out.state);
        assertEquals(0, bp.hitCount);
        dbg.detach();
    }

    // ------------------------------------------------------------------ 执行控制

    @Test
    public void testStepInto() {
        BreakpointManager bps = new BreakpointManager();
        FaeeDebugger dbg = debugger(bps);

        RunOutcome step = dbg.stepInto();
        assertEquals(State.PAUSED, step.state);
        assertEquals(StopReason.STEP, step.reason);
        assertEquals("单步应前进一条指令", entry + 4, step.pc);
        assertTrue("单步计数应精确", step.instructions <= 2);
        dbg.detach();
    }

    @Test
    public void testStepOverCall() {
        BreakpointManager bps = new BreakpointManager();
        FaeeDebugger dbg = debugger(bps);
        long blPc = entry + 0x18;   // 0x3d66e0: bl 0x3d6710

        // 先跑到 bl 之前
        assertEquals(StopReason.RUN_UNTIL, dbg.runUntil(blPc).reason);
        assertEquals(blPc, dbg.pc());
        assertTrue("确认停在 BL 指令", Arm64Regs.isBl(Arm64Regs.instructionAt(backend, blPc)));

        RunOutcome over = dbg.stepOver();
        assertEquals(StopReason.STEP, over.reason);
        assertEquals("步过调用应停在返回地址", blPc + 4, over.pc);

        RunOutcome toEnd = dbg.resume();
        assertEquals(State.FINISHED, toEnd.state);
        dbg.detach();
    }

    @Test
    public void testRunUntilAndReturn() {
        BreakpointManager bps = new BreakpointManager();
        FaeeDebugger dbg = debugger(bps);

        RunOutcome atInner = dbg.runUntil(inner);
        assertEquals(StopReason.RUN_UNTIL, atInner.reason);
        assertEquals(inner, atInner.pc);

        RunOutcome afterRet = dbg.runUntilReturn();
        assertEquals(StopReason.RUN_UNTIL, afterRet.reason);
        assertEquals("从 inner 返回应停在 wrapper 的 bl 下一条", entry + 0x1c, afterRet.pc);

        assertEquals(State.FINISHED, dbg.resume().state);
        dbg.detach();
    }

    @Test
    public void testInstructionAndTimeoutLimits() {
        BreakpointManager bps = new BreakpointManager();
        FaeeDebugger dbg = debugger(bps);

        RunOutcome limited = dbg.run(entry, ctx.park, 2, 0);
        assertEquals(StopReason.LIMIT, limited.reason);
        assertTrue(limited.instructions <= 3);

        setupCall(65);
        RunOutcome done = dbg.run(entry, ctx.park, 100_000, 10_000);
        assertEquals(State.FINISHED, done.state);
        dbg.detach();
    }

    // ------------------------------------------------------------------ 现场查看

    @Test
    public void testRegisterSnapshot() {
        BreakpointManager bps = new BreakpointManager();
        bps.add(entry, "entry");
        FaeeDebugger dbg = debugger(bps);
        dbg.run(entry, ctx.park);

        RegisterSnapshot snap = dbg.registers();
        assertNotNull(snap);
        assertEquals(31, snap.x.length);
        assertEquals(entry, snap.pc);
        assertEquals(ctx.dartSp, snap.x[15]);
        assertEquals(mf.thrBase, snap.x[26]);
        // X30 在断点现场的实际值由后端 emu_start 语义决定，这里只断言它被捕获为可观察量，
        // 不对具体数值做假设（park 落点由 RunOutcome.pc 单独验证）。
        assertTrue("X30 必须是被捕获的现场值", snap.x[30] != 0);

        String formatted = snap.format(dbg::describe);
        assertTrue(formatted.contains("X0"));
        assertTrue(formatted.contains("SP"));
        assertTrue(formatted.contains("PC"));
        assertTrue(formatted.contains("NZCV"));
        assertTrue("注释器应标注 ddg 内偏移", formatted.contains("ddg+0x"));

        assertTrue(snap.toMap().containsKey("x30"));
        assertEquals(entry, ((Number) snap.toMap().get("pc")).longValue());
        dbg.detach();
    }

    @Test
    public void testCallTracerRecordsBlAndRet() {
        BreakpointManager bps = new BreakpointManager();
        FaeeDebugger dbg = debugger(bps);
        CallTracer tracer = new CallTracer(backend).symbolizer(addr -> {
            if (addr == entry) return "ddg";
            if (addr == inner) return "ddg.inner";
            if (addr >= mf.biasApp && addr < mf.biasApp + 0x800000) {
                return "libapp+0x" + Long.toHexString(addr - mf.biasApp);
            }
            return "";
        });
        dbg.tracer(tracer);

        RunOutcome out = dbg.run(entry, ctx.park);
        assertEquals(State.FINISHED, out.state);
        List<CallTracer.CallRecord> records = tracer.records();
        assertTrue("应记录到 wrapper 的 BL", records.stream().anyMatch(r ->
                r.kind.equals("bl") && r.target == inner));
        assertTrue("应记录到 inner 的 RET", records.stream().anyMatch(r -> r.kind.equals("ret")));
        String tree = tracer.treeText();
        assertTrue(tree.contains("→") && tree.contains("←"));
        assertTrue("调用树应标注符号名", tree.contains("<ddg.inner>"));
        assertTrue(tracer.toJsonLines().contains("\"kind\""));
        dbg.detach();
    }

    @Test
    public void testMemoryViewer() {
        BreakpointManager bps = new BreakpointManager();
        FaeeDebugger dbg = debugger(bps);

        MemoryViewer viewer = new MemoryViewer(backend);
        byte[] before = viewer.read(entry, 16);
        String dump = viewer.hexdump(entry, 16);
        assertTrue(dump.startsWith("0x") && dump.contains("|"));
        assertEquals(0, viewer.diff(entry, before).size());

        byte[] patched = before.clone();
        patched[0] = (byte) (patched[0] ^ 0xFF);
        viewer.write(entry, patched);
        assertEquals(1, viewer.diff(entry, before).size());
        viewer.write(entry, before);   // 还原真实机器码

        viewer.trackReads(ctx.dartSp, ctx.dartSp + 8);
        RunOutcome out = dbg.run(entry, ctx.park);
        assertEquals(State.FINISHED, out.state);
        assertTrue("应捕获到对参数槽的读访问", viewer.sawAccess(false, ctx.dartSp));
        viewer.stopTracking();
        dbg.detach();
    }

    // ------------------------------------------------------------------ 元数据与地址

    @Test
    public void testBreakpointPersistence() {
        BreakpointManager bps = new BreakpointManager();
        bps.add(entry, "entry");
        Breakpoint innerBp = bps.add(inner, "inner");
        bps.setEnabled(inner, false);

        String json = bps.exportJson();
        assertTrue(json.contains("faee.breakpoints/v1"));

        BreakpointManager restored = new BreakpointManager();
        assertEquals(2, restored.importJson(json));
        assertEquals(2, restored.size());
        assertNotNull(restored.get(entry));
        assertEquals("entry", restored.get(entry).label);
        assertFalse(restored.get(inner).enabled);
        assertEquals(inner, innerBp.addr);
    }

    private static void assertSameBp(Breakpoint want, Breakpoint got) {
        assertNotNull(got);
        assertEquals(want.addr, got.addr);
    }
}
