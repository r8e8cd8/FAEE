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
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 诊断「函数依赖的堆局部性」：max 回放 141 条究竟依赖哪几类内存？
 *
 * Unidbg 的 EventMemHook 不转发已映射的合法 READ/WRITE（实测 hook 计数为 0），
 * 因此改用分类消融：把 840 个 64KB 块按地址段分类（compressed heap / 运行期匿名页 /
 * libflutter BSS / THR / 栈 / 其它），逐类移除后回放，定位必需类别。
 *
 * 这是诊断：始终打印各类消融结果，不作为能力通过断言；全量基线必须 PASS 作为对照。
 */
public class Q3MinimalHeapAssetTest {

    static final Path VM_JSON = Q3StringParamConstructTest.VM_JSON;
    static final Path FLUTTER = Q3StringParamConstructTest.FLUTTER;
    static final Path LIBAPP = Q3StringParamConstructTest.LIBAPP;
    private static final long MAX_INSNS = 2_000_000L;
    private static final long HEAP_LO = 0x0L, HEAP_HI = 0x200000000L;
    private static final long CHUNK = 0x100000L, SUB = 0x10000L;

    @Test
    public void measureHeapLocality() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        Q3HeapAssetColdBootTest.Asset a = new Q3HeapAssetColdBootTest.Asset();
        final CapturedFrame[] frame = new CapturedFrame[1];

        // ---------- Phase 1：活 VM dump max 专属资产 ----------
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.min.dump", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries(); rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint()); rt.patchFlags();
            assertTrue(rt.callDartInitialize(2_000_000).passed);
            Backend b = faee.backend();
            a.heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            a.appBase = rt.appBase(); a.flutterBase = rt.flutterBase();
            long codeStart = a.appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = a.appBase + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();
            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            frame[0] = AotDirectEntryExecutor.record(b, codeStart, codeEnd,
                    () -> res[0] = rt.invokeClosureWithArgs("max", 10, 2));
            assertTrue(frame[0].valid());
            a.entry = frame[0].entry; a.ret = frame[0].ret; a.aotInsns = frame[0].aotInsns;
            System.arraycopy(frame[0].regs, 0, a.regs, 0, 34);
            a.thr = frame[0].regs[3];
            for (long addr = HEAP_LO; addr < HEAP_HI; addr += CHUNK) {
                try { b.mem_read(addr, 8); } catch (Throwable e) { continue; }
                for (long sub = addr; sub < addr + CHUNK; sub += SUB) {
                    byte[] block;
                    try { block = b.mem_read(sub, (int) SUB); } catch (Throwable e) { continue; }
                    if (isAllZero(block)) continue;
                    a.blocks.put(sub, block);
                }
            }
            System.out.printf("[min] dump %d 块 (%.1f MB) heapBase=0x%x thr=0x%x%n",
                    a.blocks.size(), a.blocks.size() * 64.0 / 1024, a.heapBase, a.thr);
        }

        // ---------- 分类 ----------
        Map<String, Set<Long>> byCat = new LinkedHashMap<>();
        for (String c : new String[]{"HEAP", "RUNTIME", "FLUTTER", "THR", "STACK", "OTHER"}) {
            byCat.put(c, new TreeSet<>());
        }
        for (long addr : a.blocks.keySet()) byCat.get(category(addr, a.heapBase)).add(addr);
        for (Map.Entry<String, Set<Long>> e : byCat.entrySet()) {
            System.out.printf("[min] 类别 %-8s = %4d 块 (%.1f MB)%n",
                    e.getKey(), e.getValue().size(), e.getValue().size() * 64.0 / 1024);
        }

        // ---------- 消融：全量 + 逐类移除 ----------
        long expected = a.heapBase + (10L << 1);
        runCombo("ALL(全量基线)", off, a, frame[0], keepAll(a), expected);
        for (String remove : new String[]{"HEAP", "RUNTIME", "FLUTTER", "THR", "STACK", "OTHER"}) {
            Set<Long> keep = new TreeSet<>(a.blocks.keySet());
            keep.removeAll(byCat.get(remove));
            runCombo("去掉 " + remove + " (铺 " + keep.size() + " 块)", off, a, frame[0], keep, expected);
        }

        // ---------- 二次消融：只保留 HEAP+RUNTIME+THR，再对 HEAP 细分 ----------
        System.out.println("[min] === 二次消融：基线=HEAP+RUNTIME+THR（去掉FLUTTER）===");
        Set<Long> core = new TreeSet<>();
        core.addAll(byCat.get("HEAP")); core.addAll(byCat.get("RUNTIME")); core.addAll(byCat.get("THR"));
        runCombo("核心(HEAP+RT+THR," + core.size() + "块)", off, a, frame[0], core, expected);
        // 对 HEAP 按 1MB 粒度分组，逐组移除，找出 max 真正读到的堆块
        Map<Long, Set<Long>> heapByMb = new LinkedHashMap<>();
        for (long addr : byCat.get("HEAP")) {
            heapByMb.computeIfAbsent(addr & ~(CHUNK - 1), k -> new TreeSet<>()).add(addr);
        }
        System.out.printf("[min] HEAP 分 %d 个 1MB 组，逐组移除:%n", heapByMb.size());
        for (Map.Entry<Long, Set<Long>> g : heapByMb.entrySet()) {
            Set<Long> keep = new TreeSet<>(core);
            keep.removeAll(g.getValue());
            try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.min.heapablate", true)) {
                Backend backend = prepare(faee, off, a, keep);
                ReplayResult r = AotDirectEntryExecutor.replay(backend, frame[0], MAX_INSNS);
                boolean pass = r.ok() && r.endPc == frame[0].ret && r.endX0 == expected;
                if (!pass) {
                    System.out.printf("[min]   移除 HEAP@0x%x (%d块) -> FAIL insns=%d firstFault=%s%n",
                            g.getKey(), g.getValue().size(), r.insns,
                            r.faults.isEmpty() ? "-" : r.faults.get(0));
                }
            }
        }
        System.out.println("[min] （未列出的 HEAP 1MB 组移除后仍 PASS = max 不依赖该组）");

        // ---------- 终验：只保留实测必需的最小集 ----------
        Set<Long> minimal = new TreeSet<>();
        addMbRange(minimal, byCat.get("HEAP"), 0x100000000L, CHUNK);   // HEAP@0x100000000
        addMbRange(minimal, byCat.get("HEAP"), 0x101800000L, CHUNK);   // HEAP@0x101800000
        minimal.addAll(byCat.get("RUNTIME"));
        minimal.addAll(byCat.get("THR"));
        System.out.printf("[min] === 终验最小集 = %d 块 (%.2f MB)：HEAP14 + RUNTIME44 + THR16 ===%n",
                minimal.size(), minimal.size() * 64.0 / 1024);
        runCombo("最小集", off, a, frame[0], minimal, expected);
    }

    private static void addMbRange(Set<Long> out, Set<Long> src, long mbBase, long mbSize) {
        for (long addr : src) if (addr >= mbBase && addr < mbBase + mbSize) out.add(addr);
    }

    /** 跑一个组合，打印 PASS/FAIL 与 fault 摘要（不作为断言）。 */
    private static void runCombo(String label, VmOffsets off, Q3HeapAssetColdBootTest.Asset a,
                                  CapturedFrame frame, Set<Long> keep, long expected) throws Exception {
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.min.ablate", true)) {
            Backend backend = prepare(faee, off, a, keep);
            ReplayResult r = AotDirectEntryExecutor.replay(backend, frame, MAX_INSNS);
            boolean pass = r.ok() && r.endPc == frame.ret && r.endX0 == expected;
            String fault = r.faults.isEmpty() ? "" : " firstFault=" + r.faults.get(0);
            System.out.printf("[min] %-34s -> %s insns=%d endPc=0x%x endX0=0x%x stopped=%b%s%n",
                    label, pass ? "PASS" : "FAIL", r.insns, r.endPc, r.endX0, r.stoppedAtRet, fault);
        }
    }

    private static Set<Long> keepAll(Q3HeapAssetColdBootTest.Asset a) {
        return new TreeSet<>(a.blocks.keySet());
    }

    private static String category(long addr, long heapBase) {
        if (addr >= heapBase && addr < heapBase + 0x100000000L) return "HEAP";
        if (addr >= 0x13c00000L && addr < 0x100000000L) return "RUNTIME";
        if (addr >= 0x12e00000L && addr < 0x12f00000L) return "THR";
        if (addr >= 0x12000000L && addr < 0x14000000L) return "FLUTTER";
        if (addr >= 0xe0000000L && addr < 0xf0000000L) return "STACK";
        return "OTHER";
    }

    /** 铺资产。只铺 keep 中的块。 */
    private static Backend prepare(FaeeEmulator faee, VmOffsets off,
                                   Q3HeapAssetColdBootTest.Asset a, Set<Long> keep) throws Exception {
        DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
        rt.verifyBinaries(); rt.loadLibraries(); rt.patchFlags();
        rt.setHeapBaseOverride(a.heapBase);
        Backend backend = faee.backend();
        assertEquals("appBase 不符", a.appBase, rt.appBase());
        assertEquals("flutterBase 不符", a.flutterBase, rt.flutterBase());
        backend.mem_map(a.heapBase, 0x100000000L, 7);
        for (Map.Entry<Long, byte[]> e : a.blocks.entrySet()) {
            if (!keep.contains(e.getKey())) continue;
            long addr = e.getKey(); byte[] data = e.getValue();
            if ((addr >= 0x13c00000L && addr < 0x100000000L)
                    || (addr >= 0xe0000000L && addr < 0xf0000000L)) {
                try { backend.mem_map(addr, data.length, 7); } catch (Throwable ignore) { }
            }
            try { backend.mem_write(addr, data); } catch (Throwable ignore) { }
        }
        Q3HeapAssetColdBootTest.patchDlrtSlotsStatic(backend, off, rt.appBase(), rt.flutterBase());
        return backend;
    }

    private static boolean isAllZero(byte[] b) {
        for (byte x : b) if (x != 0) return false;
        return true;
    }

    private static void require(String label, Path p) {
        assumeTrue(label + " 不在，跳过", Files.exists(p));
    }
}
