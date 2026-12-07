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

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 验证复杂业务函数 _parseEntry 的依赖局部性，与 max(叶子) 的 74 块结论对比。
 *
 * 复用已落盘的 _parseEntry 53MB 资产，把块按地址段分类后逐类移除回放，
 * 严格断言：0 fault、停 ret、解码返回对象 text/category/scopes 对齐真机 truth。
 * 只有业务结果正确才算这类内存"必需"，避免 0 fault + 停在 ret 的假阳性。
 *
 * 诊断性质：打印各类消融的真实结果；全量基线必须严格对齐 truth 作为对照。
 */
public class Q3BusinessMinimalAssetTest {

    static final Path VM_JSON = Q3StringParamConstructTest.VM_JSON;
    static final Path FLUTTER = Q3StringParamConstructTest.FLUTTER;
    static final Path LIBAPP = Q3StringParamConstructTest.LIBAPP;
    private static final Path ASSET = Paths.get("target/faee-assets/localsend-parseEntry.heap.bin");
    private static final Path TRUTH = Paths.get("../flutter-aot-inspector/e2e_validation_report.json");
    private static final long MAX_INSNS = 2_000_000L;
    private static final long CHUNK = 0x100000L, SUB = 0x10000L;

    @Test
    public void businessDependencyLocality() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        require("asset", ASSET);
        require("truth", TRUTH);

        Q3HeapAssetColdBootTest.Asset a = Q3HeapAssetColdBootTest.readAsset(ASSET);
        VmOffsets off = VmOffsets.load(VM_JSON);
        Map<String, Object> report = Json.parseObject(Files.readString(TRUTH));
        List<?> results = (List<?>) report.get("results");

        // 选最长输入作为基线（资产用它 dump，覆盖全部字段/分支）
        String baseline = null;
        Map<?, ?> exp = null;
        for (Object ro : results) {
            Map<?, ?> row = (Map<?, ?>) ro;
            String s = (String) row.get("entry");
            if (baseline == null || s.length() > baseline.length()) {
                baseline = s;
                exp = (Map<?, ?>) row.get("expected");
            }
        }
        assertNotNull("truth 非空", baseline);
        System.out.printf("[biz] 基线输入(%d字符)=%s expected.text=%s%n",
                baseline.length(), baseline, exp.get("text"));

        CapturedFrame frame = new CapturedFrame();
        System.arraycopy(a.regs, 0, frame.regs, 0, 34);
        frame.entry = a.entry; frame.ret = a.ret; frame.aotInsns = a.aotInsns;

        // 分类
        Map<String, Set<Long>> byCat = new LinkedHashMap<>();
        for (String c : new String[]{"HEAP", "RUNTIME", "FLUTTER", "THR", "STACK", "OTHER"}) {
            byCat.put(c, new TreeSet<>());
        }
        for (long addr : a.blocks.keySet()) byCat.get(category(addr, a.heapBase)).add(addr);
        for (Map.Entry<String, Set<Long>> e : byCat.entrySet()) {
            System.out.printf("[biz] 类别 %-8s = %4d 块 (%.1f MB)%n",
                    e.getKey(), e.getValue().size(), e.getValue().size() * 64.0 / 1024);
        }

        // 全量基线 + 逐类消融（严格解码对齐 truth）
        runCombo("ALL(全量基线)", off, a, frame, baseline, exp, a.blocks.keySet(), true);
        for (String remove : new String[]{"HEAP", "RUNTIME", "FLUTTER", "THR"}) {
            Set<Long> keep = new TreeSet<>(a.blocks.keySet());
            keep.removeAll(byCat.get(remove));
            runCombo("去掉 " + remove + " (铺 " + keep.size() + " 块)",
                    off, a, frame, baseline, exp, keep, false);
        }
    }

    private static void runCombo(String label, VmOffsets off, Q3HeapAssetColdBootTest.Asset a,
                                  CapturedFrame frame, String baseline, Map<?, ?> exp,
                                  Set<Long> keep, boolean mustPass) throws Exception {
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.biz.ablate", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries(); rt.loadLibraries(); rt.patchFlags();
            rt.setHeapBaseOverride(a.heapBase);
            Backend backend = faee.backend();
            backend.mem_map(a.heapBase, 0x100000000L, 7);
            int written = 0;
            for (Map.Entry<Long, byte[]> e : a.blocks.entrySet()) {
                if (!keep.contains(e.getKey())) continue;
                long addr = e.getKey(); byte[] data = e.getValue();
                if ((addr >= 0x13c00000L && addr < 0x100000000L)
                        || (addr >= 0xe0000000L && addr < 0xf0000000L)) {
                    try { backend.mem_map(addr, data.length, 7); } catch (Throwable ignore) { }
                }
                try { backend.mem_write(addr, data); written++; } catch (Throwable ignore) { }
            }
            Q3HeapAssetColdBootTest.patchDlrtSlotsStatic(backend, off, rt.appBase(), rt.flutterBase());

            backend.mem_write(a.dataAddr, baseline.getBytes(StandardCharsets.UTF_8));
            backend.mem_write(a.dataAddr - 8, u64((long) baseline.length() << 1));

            ReplayResult r = AotDirectEntryExecutor.replay(backend, frame, MAX_INSNS);
            boolean execOk = r.ok() && r.endPc == frame.ret;
            String text = "<decode-failed>";
            boolean fieldsOk = false;
            if (execOk) {
                DartVmRuntime.ChangelogFields f = rt.decodeChangelogEntryAt(r.endX0);
                text = f.text;
                fieldsOk = fieldsMatch(f, exp);
            }
            System.out.printf("[biz] %-34s -> exec=%b fields=%b insns=%d text=%s/%s%n",
                    label, execOk, fieldsOk, r.insns, text, exp.get("text"));
            if (mustPass) {
                assertTrue("全量基线必须 0 fault 停 ret: " + r, execOk);
                assertTrue("全量基线必须对齐 truth（防假阳性）", fieldsOk);
            }
        }
    }

    private static boolean fieldsMatch(DartVmRuntime.ChangelogFields f, Map<?, ?> exp) {
        int expCat = ((Number) exp.get("category")).intValue();
        int expBreak = ((Number) exp.get("breaking")).intValue();
        String expText = (String) exp.get("text");
        List<?> expScopes = (List<?>) exp.get("scopes");
        return f.categoryValue == expCat && f.breakingValue == expBreak
                && expText.equals(f.text) && f.scopesLength == expScopes.size()
                && expScopes.equals(f.scopesItems);
    }

    private static String category(long addr, long heapBase) {
        if (addr >= heapBase && addr < heapBase + 0x100000000L) return "HEAP";
        if (addr >= 0x13c00000L && addr < 0x100000000L) return "RUNTIME";
        if (addr >= 0x12e00000L && addr < 0x12f00000L) return "THR";
        if (addr >= 0x12000000L && addr < 0x14000000L) return "FLUTTER";
        if (addr >= 0xe0000000L && addr < 0xf0000000L) return "STACK";
        return "OTHER";
    }

    private static byte[] u64(long v) {
        return java.nio.ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(v).array();
    }

    private static void require(String label, Path p) {
        assumeTrue(label + " 不在，跳过", Files.exists(p));
    }
}
