package com.faee.unidbg.test;

import com.faee.unidbg.arm.Arm64Regs;
import com.faee.unidbg.disasm.Disassembly;
import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.AotDirectEntryExecutor;
import com.faee.unidbg.vm.AotDirectEntryExecutor.CapturedFrame;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.UnHook;
import org.junit.Test;
import unicorn.UnicornConst;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 诊断（非能力宣称）：精确定位「跨函数复用」在活 VM vs 冷环境之间的第一条分叉指令。
 *
 * 背景：Q3CrossFunctionAssetTest 观察到前 64 条逐条一致、之后分叉跑飞。
 * 现有 AotDirectEntryExecutor.replay() 的 head 只记 64 条 PC（且仅 x26/x28/x21/sp），
 * 结构上无法看到分叉点。本测试独立实现全寄存器逐条 trace（不改主代码）。
 *
 * 通过标准 = 诊断成功产出证据（不是宣称跨函数复用成功）：
 *   - 活 VM self-replay 必须停在 ret、X0 正确（对照基线）；
 *   - 冷环境回放逐条对比，打印第一条 PC/寄存器分歧及其反汇编。
 * 跨函数复用是否成立，由打印的分叉证据客观判定。
 */
public class Q3CrossDivergenceDiagTest {

    static final Path VM_JSON = Q3StringParamConstructTest.VM_JSON;
    static final Path FLUTTER = Q3StringParamConstructTest.FLUTTER;
    static final Path LIBAPP = Q3StringParamConstructTest.LIBAPP;
    private static final Path ASSET = Paths.get("target/faee-assets/localsend-parseEntry.heap.bin");
    private static final long MAX_INSNS = 600L; // 覆盖已知的 141 条 self-replay 全程 + 余量
    /** 由第一轮诊断确定的分叉源地址：step#45 `ldr w3,[x2]` 的 x2 值。 */
    private static final long PROBE = 0x101880198L;

    @Test
    public void locateFirstDivergence() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        require("heap 资产", ASSET);

        Q3HeapAssetColdBootTest.Asset a = Q3HeapAssetColdBootTest.readAsset(ASSET);
        assertEquals("资产 app 指纹不符", a.appSha, sha256(LIBAPP));
        assertEquals("资产 flutter 指纹不符", a.flutterSha, sha256(FLUTTER));
        VmOffsets off = VmOffsets.load(VM_JSON);

        // ---------- Phase 1：活 VM 录 max frame + 自身回放全寄存器 trace ----------
        Trace liveTrace;
        CapturedFrame[] maxFrame = new CapturedFrame[1];
        Map<Long, String> dis = new LinkedHashMap<>();
        long liveHeapBase;
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.diag.record", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);

            long appBase = rt.appBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();
            Backend b = faee.backend();

            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            maxFrame[0] = AotDirectEntryExecutor.record(b, codeStart, codeEnd,
                    () -> res[0] = rt.invokeClosureWithArgs("max", 10, 2));
            assertTrue("必须录到 max 的 AOT 现场", maxFrame[0].valid());
            assertTrue("max 基线调用不能报错", res[0] == null || res[0].error == null);

            liveHeapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            System.out.printf("[diag] Phase1 探针 mem[0x%x-16..+48]: %s%n", PROBE, probe(b));
            liveTrace = fullTraceReplay(b, maxFrame[0], MAX_INSNS);

            // 缓存入口附近反汇编，供 Phase 2 对照两个 PC（含已关闭的活 VM 的 PC）
            for (Disassembly.Insn ins : new Disassembly(faee.raw()).range(maxFrame[0].entry, 700)) {
                dis.put(ins.addr, String.format("%-8s %s", ins.mnemonic, ins.opStr));
            }
            long expected = liveHeapBase + (10L << 1);
            System.out.printf("[diag] Phase1 活VM self-replay: %s%n", liveTrace.summary());
            System.out.printf("[diag]   frames: entry=0x%x ret=0x%x heapBase=0x%x(资产=0x%x) "
                            + "thr=0x%x(资产=0x%x) expectedX0=0x%x%n",
                    maxFrame[0].entry, maxFrame[0].ret, liveHeapBase, a.heapBase,
                    maxFrame[0].regs[3], a.thr, expected);
            assertTrue("活VM self-replay 必须停在 ret", liveTrace.stopped);
            assertEquals("活VM self-replay X0 必须正确", expected, liveTrace.endX0);
        }

        // ---------- Phase 2：全新 emulator，只铺 _parseEntry 资产 + 同一个 max frame ----------
        Trace coldTrace;
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.diag.replay", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            rt.patchFlags();
            rt.setHeapBaseOverride(a.heapBase);
            Backend backend = faee.backend();
            assertEquals("appBase 必须与资产一致", a.appBase, rt.appBase());
            assertEquals("flutterBase 必须与资产一致", a.flutterBase, rt.flutterBase());

            backend.mem_map(a.heapBase, 0x100000000L, 7);
            for (Map.Entry<Long, byte[]> e : a.blocks.entrySet()) {
                long addr = e.getKey();
                byte[] data = e.getValue();
                if ((addr >= 0x13c00000L && addr < 0x100000000L)
                        || (addr >= 0xe0000000L && addr < 0xf0000000L)) {
                    try { backend.mem_map(addr, data.length, 7); } catch (Throwable ignore) { }
                }
                try { backend.mem_write(addr, data); } catch (Throwable ignore) { }
            }
            Q3HeapAssetColdBootTest.patchDlrtSlotsStatic(backend, off, rt.appBase(), rt.flutterBase());
            System.out.printf("[diag] Phase2 探针 mem[0x%x-16..+48]: %s%n", PROBE, probe(backend));

            coldTrace = fullTraceReplay(backend, maxFrame[0], MAX_INSNS);
            System.out.printf("[diag] Phase2 冷环境回放: %s%n", coldTrace.summary());

            // ---------- 逐条对比，找第一条分叉 ----------
            int n = Math.min(liveTrace.steps.size(), coldTrace.steps.size());
            int fork = -1;
            for (int i = 0; i < n; i++) {
                Step l = liveTrace.steps.get(i), c = coldTrace.steps.get(i);
                if (l.pc != c.pc) { fork = i; break; }
                for (int r = 0; r < l.regs.length; r++) {
                    if (l.regs[r] != c.regs[r]) { fork = i; break; }
                }
                if (fork >= 0) break;
            }
            if (fork < 0) {
                System.out.printf("[diag] 前 %d 条 PC+寄存器完全一致（分叉在更后面或已停在 ret）%n", n);
                return;
            }
            Step l = liveTrace.steps.get(fork), c = coldTrace.steps.get(fork);
            System.out.printf("[diag] === 第一条分叉: step#%d (0-based)%n", fork);
            System.out.printf("[diag]   活VM PC=0x%x : %s%n", l.pc, dis.get(l.pc));
            System.out.printf("[diag]   冷环境 PC=0x%x : %s%n", c.pc, dis.get(c.pc));
            // 分叉上下文（前后各 2 条 PC）
            for (int k = Math.max(0, fork - 5); k <= Math.min(n - 1, fork + 3); k++) {
                Step lk = liveTrace.steps.get(k), ck = coldTrace.steps.get(k);
                System.out.printf("[diag]   ctx#%d pc=0x%x : %-24s x3(live)=0x%x x3(cold)=0x%x x2=0x%x %s%n",
                        k, lk.pc, dis.get(lk.pc), lk.regs[3], ck.regs[3], lk.regs[2],
                        k == fork ? "<<< FORK(diff already present)" : "");
            }
            // 所有差异寄存器
            for (int r = 0; r < l.regs.length; r++) {
                if (l.regs[r] != c.regs[r]) {
                    System.out.printf("[diag]   DIFF %-5s live=0x%x cold=0x%x (xor=0x%x)%n",
                            regName(r), l.regs[r], c.regs[r], l.regs[r] ^ c.regs[r]);
                }
            }
            // 分叉点处两侧内存采样：看是否某个关键字段在冷环境缺失
            System.out.printf("[diag]   分叉点关键寄存器冷值: x0=0x%x x1=0x%x x2=0x%x x20=0x%x "
                            + "x26=0x%x x28=0x%x sp=0x%x%n",
                    c.regs[0], c.regs[1], c.regs[2], c.regs[20], c.regs[26], c.regs[28], c.regs[31]);
        }
    }

    // ---------- 全寄存器逐条 trace（独立实现，不改主代码）----------

    static final class Step {
        final long pc;
        final long[] regs; // 0..30=x0..x30, 31=sp, 32=nzcv
        Step(long pc, long[] regs) { this.pc = pc; this.regs = regs; }
    }

    static final class Trace {
        final List<Step> steps = new ArrayList<>();
        final List<String> faults = new ArrayList<>();
        long insns;
        boolean stopped;
        String error;
        long endPc, endX0;

        String summary() {
            return String.format("steps=%d stopped=%b endPc=0x%x endX0=0x%x faults=%d error=%s",
                    steps.size(), stopped, endPc, endX0, faults.size(), error);
        }
    }

    private static Trace fullTraceReplay(Backend b, CapturedFrame frame, long maxInsns) {
        AotDirectEntryExecutor.restore(b, frame);
        Trace t = new Trace();
        final UnHook[] codeHolder = new UnHook[1];
        final UnHook[] faultHolder = new UnHook[1];

        CodeHook code = new CodeHook() {
            @Override public void onAttach(UnHook unHook) { codeHolder[0] = unHook; }
            @Override public void hook(Backend b, long address, int size, Object user) {
                t.insns++;
                long[] r = new long[33];
                for (int i = 0; i <= 30; i++) r[i] = Arm64Regs.readX(b, i);
                r[31] = Arm64Regs.readSp(b);
                r[32] = Arm64Regs.readNzcv(b);
                t.steps.add(new Step(address, r));
                if (address == frame.ret) { t.stopped = true; b.emu_stop(); }
            }
            @Override public void detach() { }
        };
        b.hook_add_new(code, 1, Long.MAX_VALUE, null);

        EventMemHook fault = new EventMemHook() {
            @Override public void onAttach(UnHook unHook) { faultHolder[0] = unHook; }
            @Override public boolean hook(Backend b, long address, int size, long value,
                                          Object user, UnmappedType type) {
                t.faults.add(String.format("%s addr=0x%x pc=0x%x", type, address, Arm64Regs.readPc(b)));
                return false;
            }
            @Override public void detach() { }
        };
        b.hook_add_new(fault,
                UnicornConst.UC_HOOK_MEM_READ_UNMAPPED
                        | UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED
                        | UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED, null);

        try {
            b.emu_start(frame.entry, 0, 0, maxInsns);
        } catch (Throwable th) {
            t.error = th.getClass().getSimpleName() + ": " + th.getMessage();
        } finally {
            if (codeHolder[0] != null) codeHolder[0].unhook();
            if (faultHolder[0] != null) faultHolder[0].unhook();
        }
        t.endPc = b.reg_read(unicorn.Arm64Const.UC_ARM64_REG_PC).longValue();
        t.endX0 = b.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0).longValue();
        return t;
    }

    /** 打印探针地址附近内存（含 ASCII），验证分叉源地址两侧的内容差异。 */
    private static String probe(Backend b) {
        try {
            byte[] mem = b.mem_read(PROBE - 16, 64);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < mem.length; i += 8) {
                long q = 0;
                for (int j = 0; j < 8; j++) q |= ((long) (mem[i + j] & 0xff)) << (8 * j);
                sb.append(String.format("%n      @0x%x: 0x%016x  ", PROBE - 16 + i, q));
                for (int j = 0; j < 8; j++) {
                    byte c = mem[i + j];
                    sb.append(c >= 0x20 && c < 0x7f ? (char) c : '.');
                }
            }
            return sb.toString();
        } catch (Throwable t) {
            return " <unreadable: " + t + ">";
        }
    }

    private static String regName(int i) {
        if (i <= 30) return "x" + i;
        if (i == 31) return "sp";
        if (i == 32) return "nzcv";
        return "r" + i;
    }

    private static void require(String label, Path p) {
        assumeTrue(label + " 不在，跳过", Files.exists(p));
    }

    private static String sha256(Path p) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p));
        StringBuilder sb = new StringBuilder();
        for (byte x : digest) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
