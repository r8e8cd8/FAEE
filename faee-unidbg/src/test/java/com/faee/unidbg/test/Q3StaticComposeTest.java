package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.json.Json;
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
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 静态生成拼图验证：证明「ELF 可生成部分 + HEAP 基线 + 函数增量」= 可跑通函数。
 *
 * 内存底由三部分构成，模拟未来的静态生成结果：
 *   (1) loadLibraries + patchDlrtSlotsStatic —— 纯静态，框架已具备（27.5MB 中大部分）
 *   (2) HEAP 353 块 —— 从干净基线取（未来由 Deserializer 生成）
 *   (3) 函数增量 27 块 —— 从 parseEntry 资产取（未来由参数构造生成）
 * 全程不调 Dart_Initialize（在 replay emulator 里），严格对齐 truth。
 *
 * 若 PASS：证明静态生成只需攻「22MB HEAP 反序列化」这一处，其余链路已通。
 */
public class Q3StaticComposeTest {

    static final Path VM_JSON = Q3StringParamConstructTest.VM_JSON;
    static final Path FLUTTER = Q3StringParamConstructTest.FLUTTER;
    static final Path LIBAPP = Q3StringParamConstructTest.LIBAPP;
    static final Path ASSET = Paths.get("target/faee-assets/localsend-parseEntry.heap.bin");
    static final Path TRUTH = Paths.get("../flutter-aot-inspector/e2e_validation_report.json");

    static final long HEAP_LO = 0x0L, HEAP_HI = 0x200000000L;
    static final long CHUNK = 0x100000L, SUB = 0x10000L;
    static final long MAX_INSNS = 2_000_000L;

    private static void require(String l, Path p) { assumeTrue(l + " 不在", Files.exists(p)); }

    /** 从活 VM dump 干净基线（仅用于本测试产生"未来静态生成的等价物"）。 */
    private static Map<Long, byte[]> dumpBaseline(VmOffsets off) throws Exception {
        java.util.Map<Long, byte[]> blocks = new java.util.TreeMap<>();
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.compose.dump", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries(); rt.loadLibraries(); assertTrue(rt.verifyInitFingerprint()); rt.patchFlags();
            assertTrue(rt.callDartInitialize(2_000_000).passed);
            assertNull(rt.prepareIsolate());
            Backend b = faee.backend();
            dumpInto(b, blocks);
        }
        return blocks;
    }

    private static void dumpInto(Backend b, Map<Long, byte[]> blocks) {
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

    @Test
    public void composeStaticLayersAndReplay() throws Exception {
        require("vm.json", VM_JSON); require("libflutter", FLUTTER);
        require("libapp", LIBAPP); require("资产", ASSET); require("truth", TRUTH);
        VmOffsets off = VmOffsets.load(VM_JSON);
        Q3HeapAssetColdBootTest.Asset a = Q3HeapAssetColdBootTest.readAsset(ASSET);
        Map<Long, byte[]> baseline = dumpBaseline(off);

        // HEAP 块（来自基线）
        int heapBlocks = 0;
        for (Long addr : baseline.keySet()) if (addr >= a.heapBase && addr < a.heapBase + 0x100000000L) heapBlocks++;
        System.out.printf("[compose] 基线 HEAP 块=%d (未来由 Deserializer 生成)%n", heapBlocks);

        Map<String, Object> report = Json.parseObject(Files.readString(TRUTH));
        List<?> results = (List<?>) report.get("results");

        CapturedFrame frame = new CapturedFrame();
        System.arraycopy(a.regs, 0, frame.regs, 0, 34);
        frame.entry = a.entry; frame.ret = a.ret; frame.aotInsns = a.aotInsns;

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.compose.replay", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries(); rt.loadLibraries(); rt.patchFlags();
            rt.setHeapBaseOverride(a.heapBase);
            Backend backend = faee.backend();
            assertEquals(a.appBase, rt.appBase());
            assertEquals(a.flutterBase, rt.flutterBase());

            // 层(1): ELF 加载已由 loadLibraries 完成；补静态 DLRT
            Q3HeapAssetColdBootTest.patchDlrtSlotsStatic(backend, off, rt.appBase(), rt.flutterBase());
            // 层(2)+(3): 基线 HEAP + 资产里所有非 HEAP 块（RUNTIME/THR/FLUTTER/函数增量）
            backend.mem_map(a.heapBase, 0x100000000L, 7);
            int written = 0;
            for (Map.Entry<Long, byte[]> e : baseline.entrySet()) {
                long addr = e.getKey();
                if (addr < a.heapBase || addr >= a.heapBase + 0x100000000L) continue; // 只铺 HEAP
                try { backend.mem_write(addr, e.getValue()); written++; } catch (Throwable ignore) { }
            }
            for (Map.Entry<Long, byte[]> e : a.blocks.entrySet()) {
                long addr = e.getKey();
                // HEAP 区：基线已铺，但资产里与基线不同的块（函数增量）要覆盖上去
                byte[] data = e.getValue();
                if ((addr >= 0x13c00000L && addr < 0x100000000L)
                        || (addr >= 0xe0000000L && addr < 0xf0000000L)) {
                    try { backend.mem_map(addr, data.length, 7); } catch (Throwable ignore) { }
                }
                try { backend.mem_write(addr, data); written++; } catch (Throwable ignore) { }
            }
            System.out.printf("[compose] 铺回 %d 块（基线HEAP + 资产非HEAP）%n", written);

            int passed = 0;
            for (Object ro : results) {
                Map<?, ?> row = (Map<?, ?>) ro;
                String input = (String) row.get("entry");
                Map<?, ?> exp = (Map<?, ?>) row.get("expected");
                assertTrue("目标不能长于基线", input.length() <= a.baselineLen);
                backend.mem_write(a.dataAddr, input.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                backend.mem_write(a.dataAddr - 8,
                        java.nio.ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                                .putLong((long) input.length() << 1).array());

                ReplayResult r = AotDirectEntryExecutor.replay(backend, frame, MAX_INSNS);
                assertTrue("回放不得异常 " + input + ": " + r, r.ok());
                assertEquals("必须停在 ret", frame.ret, r.endPc);
                DartVmRuntime.ChangelogFields f = rt.decodeChangelogEntryAt(r.endX0);
                int expCat = ((Number) exp.get("category")).intValue();
                int expBreak = ((Number) exp.get("breaking")).intValue();
                String expText = (String) exp.get("text");
                boolean ok = f.categoryValue == expCat && f.breakingValue == expBreak && expText.equals(f.text);
                if (ok) passed++;
                System.out.printf("[compose] %-32s insns=%d cat=%d/%d text=%s/%s pass=%s%n",
                        input, r.insns, f.categoryValue, expCat, f.text, expText, ok);
            }
            System.out.printf("[compose] === 静态拼图回放 %d/%d（replay 中 0 次 Dart_Initialize）===%n",
                    passed, results.size());
            assertEquals("静态拼图必须全部对齐 truth", results.size(), passed);
        }
    }

    private static boolean isAllZero(byte[] b) {
        for (byte x : b) if (x != 0) return false;
        return true;
    }
}
