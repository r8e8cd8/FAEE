package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 静态生成内存块 —— 第一步可行性验证：App 级「干净 heap 基线」。
 *
 * 断点：callDartInitialize + prepareIsolate 之后、调用任何业务函数之前 dump heap。
 * 这是「App 级通用」状态（与具体函数无关），若它跨 emulator 确定性一致，
 * 则静态生成目标可降为：一次性复刻「VM/ISO snapshot 反序列化 → 初始堆」+ 每函数少量状态。
 *
 * 两个实验（均不作为能力通过断言，只产出证据）：
 *   1. 两次独立 emulator dump 基线，逐块字节比对 → 确定性
 *   2. 基线 vs 已落盘 parseEntry 资产 → 每函数额外状态量
 */
public class Q3StaticHeapBaselineTest {

    static final Path VM_JSON = Q3StringParamConstructTest.VM_JSON;
    static final Path FLUTTER = Q3StringParamConstructTest.FLUTTER;
    static final Path LIBAPP = Q3StringParamConstructTest.LIBAPP;
    static final Path ASSET = Paths.get("target/faee-assets/localsend-parseEntry.heap.bin");

    private static final long HEAP_LO = 0x0L, HEAP_HI = 0x200000000L;
    private static final long CHUNK = 0x100000L, SUB = 0x10000L;

    private static void require(String label, Path p) {
        assumeTrue(label + " 不在，跳过", Files.exists(p));
    }

    /** dump 干净基线（initialize + isolate 之后、业务函数之前）。 */
    private static Map<Long, byte[]> dumpBaseline(VmOffsets off, String tag) throws Exception {
        Map<Long, byte[]> blocks = new TreeMap<>();
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.baseline." + tag, true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("Dart_Initialize 必须通过", rt.callDartInitialize(2_000_000).passed);
            String prep = rt.prepareIsolate();
            assertNull("isolate 准备必须成功: " + prep, prep);

            Backend b = faee.backend();
            long heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            System.out.printf("[base] %s dump: heapBase=0x%x app=0x%x flt=0x%x%n",
                    tag, heapBase, rt.appBase(), rt.flutterBase());

            int nonzero = 0;
            for (long addr = HEAP_LO; addr < HEAP_HI; addr += CHUNK) {
                try { b.mem_read(addr, 8); } catch (Throwable e) { continue; }
                for (long sub = addr; sub < addr + CHUNK; sub += SUB) {
                    byte[] block;
                    try { block = b.mem_read(sub, (int) SUB); } catch (Throwable e) { continue; }
                    if (isAllZero(block)) continue;
                    blocks.put(sub, block);
                    nonzero++;
                }
            }
            System.out.printf("[base] %s dump %d 块 (%.1f MB)%n",
                    tag, nonzero, nonzero * 64.0 / 1024);
        }
        return blocks;
    }

    @Test
    public void baselineDeterminismAndFunctionDelta() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        require("资产", ASSET);
        VmOffsets off = VmOffsets.load(VM_JSON);

        // ---------- 实验 1：两次独立基线 ----------
        Map<Long, byte[]> b1 = dumpBaseline(off, "run1");
        Map<Long, byte[]> b2 = dumpBaseline(off, "run2");
        compare("基线 run1 vs run2（确定性）", b1, b2);

        // ---------- 实验 2：基线 vs parseEntry 资产 ----------
        Q3HeapAssetColdBootTest.Asset a = Q3HeapAssetColdBootTest.readAsset(ASSET);
        compare("基线 run1 vs parseEntry资产（每函数额外状态）", b1, a.blocks);

        // ---------- 基线的地址分类统计 ----------
        long heapBase = 0x100000000L;
        Map<String, int[]> cat = new TreeMap<>();
        for (String c : new String[]{"HEAP","RUNTIME","THR","FLUTTER","STACK","OTHER"}) {
            cat.put(c, new int[2]);
        }
        for (Map.Entry<Long, byte[]> e : b1.entrySet()) {
            String c = category(e.getKey(), heapBase);
            cat.get(c)[0]++;
            cat.get(c)[1] += e.getValue().length;
        }
        System.out.println("[base] 基线分类:");
        for (Map.Entry<String, int[]> e : cat.entrySet()) {
            if (e.getValue()[0] == 0) continue;
            System.out.printf("[base]   %-8s %4d 块 %.1f MB%n",
                    e.getKey(), e.getValue()[0], e.getValue()[1] / 1048576.0);
        }
    }

    /** 逐块比对：块集合差 + 同址内容差。 */
    private static void compare(String label, Map<Long, byte[]> x, Map<Long, byte[]> y) {
        int sameAddrSameBytes = 0, sameAddrDiffBytes = 0, onlyX = 0, onlyY = 0;
        long diffBytesTotal = 0;
        for (Map.Entry<Long, byte[]> e : x.entrySet()) {
            byte[] yy = y.get(e.getKey());
            if (yy == null) { onlyX++; continue; }
            if (Arrays.equals(e.getValue(), yy)) sameAddrSameBytes++;
            else {
                sameAddrDiffBytes++;
                diffBytesTotal += countDiff(e.getValue(), yy);
            }
        }
        for (Long addr : y.keySet()) if (!x.containsKey(addr)) onlyY++;

        System.out.printf("[base] === %s ===%n", label);
        System.out.printf("[base]   X块=%d Y块=%d | 同址同字节=%d 同址不同=%d 仅X=%d 仅Y=%d 差异字节=%d%n",
                x.size(), y.size(), sameAddrSameBytes, sameAddrDiffBytes, onlyX, onlyY, diffBytesTotal);
    }

    private static long countDiff(byte[] a, byte[] b) {
        long n = 0;
        for (int i = 0; i < Math.min(a.length, b.length); i++) if (a[i] != b[i]) n++;
        n += Math.abs(a.length - b.length);
        return n;
    }

    private static String category(long addr, long heapBase) {
        if (heapBase <= addr && addr < heapBase + 0x100000000L) return "HEAP";
        if (addr >= 0x13c00000L && addr < 0x100000000L) return "RUNTIME";
        if (addr >= 0x12e00000L && addr < 0x12f00000L) return "THR";
        if (addr >= 0x12000000L && addr < 0x14000000L) return "FLUTTER";
        if (addr >= 0xe0000000L && addr < 0xf0000000L) return "STACK";
        return "OTHER";
    }

    private static boolean isAllZero(byte[] b) {
        for (byte x : b) if (x != 0) return false;
        return true;
    }
}
