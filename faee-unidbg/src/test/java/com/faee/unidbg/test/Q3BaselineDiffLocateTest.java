package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 定位「干净基线」的两类差异块：
 *   A. 跨两次 initialize 的 7 块非确定字节 —— 静态生成必须能解释/填充它们
 *   B. 基线 vs parseEntry 资产的 27 块函数增量 —— 每函数静态生成的最小目标
 *
 * 打印每个差异块的：地址 / 类别 / 差异字节数 / 前若干差异偏移与值。
 */
public class Q3BaselineDiffLocateTest {

    static final Path VM_JSON = Q3StringParamConstructTest.VM_JSON;
    static final Path FLUTTER = Q3StringParamConstructTest.FLUTTER;
    static final Path LIBAPP = Q3StringParamConstructTest.LIBAPP;
    static final Path ASSET = Paths.get("target/faee-assets/localsend-parseEntry.heap.bin");

    private static final long HEAP_LO = 0x0L, HEAP_HI = 0x200000000L;
    private static final long CHUNK = 0x100000L, SUB = 0x10000L;

    private static void require(String l, Path p) { assumeTrue(l + " 不在", Files.exists(p)); }

    private static Map<Long, byte[]> dump(VmOffsets off, String tag) throws Exception {
        Map<Long, byte[]> blocks = new TreeMap<>();
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.baselocate." + tag, true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries(); rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint()); rt.patchFlags();
            assertTrue(rt.callDartInitialize(2_000_000).passed);
            assertNull(rt.prepareIsolate());
            Backend b = faee.backend();
            for (long addr = HEAP_LO; addr < HEAP_HI; addr += CHUNK) {
                try { b.mem_read(addr, 8); } catch (Throwable e) { continue; }
                for (long sub = addr; sub < addr + CHUNK; sub += SUB) {
                    byte[] block;
                    try { block = b.mem_read(sub, (int) SUB); } catch (Throwable e) { continue; }
                    if (isAllZero(block)) continue;
                    blocks.put(sub, block);
                }
            }
        }
        return blocks;
    }

    @Test
    public void locate() throws Exception {
        require("vm.json", VM_JSON); require("libflutter", FLUTTER);
        require("libapp", LIBAPP); require("资产", ASSET);
        VmOffsets off = VmOffsets.load(VM_JSON);

        Map<Long, byte[]> b1 = dump(off, "r1");
        Map<Long, byte[]> b2 = dump(off, "r2");
        Q3HeapAssetColdBootTest.Asset a = Q3HeapAssetColdBootTest.readAsset(ASSET);

        System.out.println("[loc] === A. 基线非确定块（run1 vs run2）===");
        diff(b1, b2, 8);
        System.out.println("[loc] === B. 函数增量块（基线 run1 vs parseEntry资产）===");
        diff(b1, a.blocks, 8);
    }

    private static void diff(Map<Long, byte[]> x, Map<Long, byte[]> y, int show) {
        int shown = 0;
        for (Map.Entry<Long, byte[]> e : x.entrySet()) {
            byte[] yy = y.get(e.getKey());
            if (yy == null || java.util.Arrays.equals(e.getValue(), yy)) continue;
            byte[] xx = e.getValue();
            int ndiff = 0;
            StringBuilder sb = new StringBuilder();
            int n = Math.min(xx.length, yy.length);
            for (int i = 0; i < n; i++) {
                if (xx[i] != yy[i]) {
                    ndiff++;
                    if (ndiff <= show) {
                        sb.append(String.format(" +0x%x:%02x->%02x", i, xx[i] & 0xff, yy[i] & 0xff));
                    }
                }
            }
            System.out.printf("[loc]   0x%x (%s) diffBytes=%d%s%n",
                    e.getKey(), cat(e.getKey()), ndiff, sb);
            shown++;
        }
        for (Long addr : y.keySet()) if (!x.containsKey(addr)) {
            System.out.printf("[loc]   0x%x (%s) ONLY-IN-Y len=%d%n",
                    addr, cat(addr), y.get(addr).length);
        }
        System.out.printf("[loc]   共 %d 个差异块%n", shown);
    }

    private static String cat(long addr) {
        if (addr >= 0x100000000L && addr < 0x200000000L) return "HEAP";
        if (addr >= 0x13c00000L && addr < 0x100000000L) return "RUNTIME";
        if (addr >= 0x12e00000L && addr < 0x12f00000L) return "THR";
        if (addr >= 0x12000000L && addr < 0x14000000L) return "FLUTTER";
        return "OTHER";
    }

    private static boolean isAllZero(byte[] b) {
        for (byte x : b) if (x != 0) return false;
        return true;
    }
}
