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
 * 静态生成核心判定：内存块里有多少在 Dart_Initialize 之前就已存在？
 *
 * 阶段 A：loadLibraries + patchFlags + patchDlrtSlotsStatic 之后（不调 Dart_Initialize）dump 内存。
 * 阶段 B：再调 Dart_Initialize + prepareIsolate 之后 dump（干净基线）。
 * 逐块比对：
 *   - A 中已存在且与 B 相同 → 可由纯 ELF 加载 + 静态重定位生成（不需 Deserializer）
 *   - B 中新增/改变 → 需 Dart_Initialize（Deserializer / 运行期初始化）
 *
 * 注意：A 阶段没有 8GiB reserve，heapBase 取不到，HEAP 区未映射，这是预期的。
 */
public class Q3PreInitMemoryTest {

    static final Path VM_JSON = Q3StringParamConstructTest.VM_JSON;
    static final Path FLUTTER = Q3StringParamConstructTest.FLUTTER;
    static final Path LIBAPP = Q3StringParamConstructTest.LIBAPP;

    private static final long HEAP_LO = 0x0L, HEAP_HI = 0x200000000L;
    private static final long CHUNK = 0x100000L, SUB = 0x10000L;

    private static void require(String l, Path p) { assumeTrue(l + " 不在", Files.exists(p)); }

    private static Map<Long, byte[]> dump(Backend b) {
        Map<Long, byte[]> blocks = new TreeMap<>();
        for (long addr = HEAP_LO; addr < HEAP_HI; addr += CHUNK) {
            try { b.mem_read(addr, 8); } catch (Throwable e) { continue; }
            for (long sub = addr; sub < addr + CHUNK; sub += SUB) {
                byte[] block;
                try { block = b.mem_read(sub, (int) SUB); } catch (Throwable e) { continue; }
                if (isAllZero(block)) continue;
                blocks.put(sub, block);
            }
        }
        return blocks;
    }

    @Test
    public void preInitCoverage() throws Exception {
        require("vm.json", VM_JSON); require("libflutter", FLUTTER); require("libapp", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        Map<Long, byte[]> pre, post;
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.preinit", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            rt.patchFlags();
            // 静态重定位 DLRT 槽（脱机模式用的就是这个方法）
            Q3HeapAssetColdBootTest.patchDlrtSlotsStatic(faee.backend(), off, rt.appBase(), rt.flutterBase());
            pre = dump(faee.backend());
            System.out.printf("[pre] A(loadLibraries后,无Init) = %d 块 (%.1f MB)%n",
                    pre.size(), pre.size() * 64.0 / 1024);
            printCat("A", pre);

            assertTrue("Dart_Initialize 必须通过", rt.callDartInitialize(2_000_000).passed);
            assertNull(rt.prepareIsolate());
            post = dump(faee.backend());
            System.out.printf("[pre] B(Init+isolate后) = %d 块 (%.1f MB)%n",
                    post.size(), post.size() * 64.0 / 1024);
        }

        // A 中已存在且与 B 相同的块 = 静态可生成
        int aSame = 0, aChanged = 0, bNew = 0;
        long aSameBytes = 0, aChangedBytes = 0, bNewBytes = 0;
        Map<String, int[]> catSame = new TreeMap<>(), catNew = new TreeMap<>();
        for (String c : cats()) { catSame.put(c, new int[2]); catNew.put(c, new int[2]); }

        for (Map.Entry<Long, byte[]> e : pre.entrySet()) {
            byte[] pb = post.get(e.getKey());
            String c = cat(e.getKey());
            if (pb != null && Arrays.equals(e.getValue(), pb)) {
                aSame++; aSameBytes += e.getValue().length;
                catSame.get(c)[0]++; catSame.get(c)[1] += e.getValue().length;
            } else {
                aChanged++; aChangedBytes += e.getValue().length;
            }
        }
        for (Map.Entry<Long, byte[]> e : post.entrySet()) {
            if (!pre.containsKey(e.getKey())) {
                bNew++; bNewBytes += e.getValue().length;
                String c = cat(e.getKey());
                catNew.get(c)[0]++; catNew.get(c)[1] += e.getValue().length;
            }
        }
        int aOnly = 0;
        for (Long addr : pre.keySet()) if (!post.containsKey(addr)) aOnly++;

        System.out.println("[pre] === 静态可生成性判定 ===");
        System.out.printf("[pre]   A块=%d B块=%d | A与B逐字节相同=%d (%.1f MB) | A改变=%d | A消失=%d | B新增=%d (%.1f MB)%n",
                pre.size(), post.size(), aSame, aSameBytes / 1048576.0,
                aChanged, aOnly, bNew, bNewBytes / 1048576.0);
        System.out.println("[pre]   A∩B 相同的块按类别（= 纯静态可生成）:");
        for (String c : cats()) {
            int[] v = catSame.get(c);
            if (v[0] > 0) System.out.printf("[pre]     %-8s %4d 块 %.1f MB%n", c, v[0], v[1] / 1048576.0);
        }
        System.out.println("[pre]   B新增的块按类别（= 需 Dart_Initialize）:");
        for (String c : cats()) {
            int[] v = catNew.get(c);
            if (v[0] > 0) System.out.printf("[pre]     %-8s %4d 块 %.1f MB%n", c, v[0], v[1] / 1048576.0);
        }
    }

    private static String[] cats() { return new String[]{"HEAP","RUNTIME","THR","FLUTTER","STACK","OTHER"}; }

    private static String cat(long addr) {
        if (addr >= 0x100000000L && addr < 0x200000000L) return "HEAP";
        if (addr >= 0x13c00000L && addr < 0x100000000L) return "RUNTIME";
        if (addr >= 0x12e00000L && addr < 0x12f00000L) return "THR";
        if (addr >= 0x12000000L && addr < 0x14000000L) return "FLUTTER";
        if (addr >= 0xe0000000L && addr < 0xf0000000L) return "STACK";
        return "OTHER";
    }

    private static void printCat(String tag, Map<Long, byte[]> m) {
        Map<String, int[]> c = new TreeMap<>();
        for (String x : cats()) c.put(x, new int[2]);
        for (Map.Entry<Long, byte[]> e : m.entrySet()) {
            String k = cat(e.getKey());
            c.get(k)[0]++; c.get(k)[1] += e.getValue().length;
        }
        for (String k : cats()) if (c.get(k)[0] > 0) {
            System.out.printf("[pre]   %s %-8s %4d 块 %.1f MB%n", tag, k, c.get(k)[0], c.get(k)[1] / 1048576.0);
        }
    }

    private static boolean isAllZero(byte[] b) {
        for (byte x : b) if (x != 0) return false;
        return true;
    }
}
