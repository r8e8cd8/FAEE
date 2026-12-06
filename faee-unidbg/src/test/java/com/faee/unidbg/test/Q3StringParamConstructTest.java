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
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 从零构造 String 参数：只录一次 _parseEntry(String) 现场（用最长输入预留 data 空间），
 * 之后不调用任何 Dart API，直接改写堆里 String 对象的 data 字节 + length Smi，
 * 回放并解码返回对象，对齐真机 truth。
 *
 * 对象布局（实测，OneByteString）：
 *   [data - 16] = 对象头/class 字段（0x5e35c，19/31 字符基线里值相同，不能动）；
 *   [data - 8]  = length Smi（len&lt;&lt;1，如 31 字符 = 0x3e）；
 *   [data + 0]  = ASCII 字节（变长，最多到基线长度）。
 * 给定任意 ≤ 基线长度的字符串即可算出全部需改字节，无需 Dart_NewStringFromCString。
 *
 * 诚实边界：初始现场仍需一次正常调用录制（拿对象指针与栈/context/THR）；
 * 目标字符串不能长于基线（否则 data 区越界写到下一个对象）；只验证 OneByteString（ASCII）。
 */
public class Q3StringParamConstructTest {

    static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.ls.vm.json", "../flutter-aot-inspector/profiles/localsend-arm64.vm.json"));
    static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.ls.flutter", "../extract/elf/libflutter.so"));
    static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.ls.app", "../extract/elf/libapp.so"));
    private static final Path TRUTH = Paths.get("../flutter-aot-inspector/e2e_validation_report.json");
    private static final long MAX_INSNS = 2_000_000L;

    private static void require(String label, Path p) {
        assumeTrue(label + " 不在，跳过", Files.exists(p));
    }

    @Test
    public void constructStringParamMatrix() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        require("truth", TRUTH);
        VmOffsets off = VmOffsets.load(VM_JSON);

        Map<String, Object> report = Json.parseObject(Files.readString(TRUTH));
        List<?> results = (List<?>) report.get("results");

        // 找最长输入作为基线（预留足够 data 空间）
        String baseline = null;
        for (Object ro : results) {
            String s = (String) ((Map<?, ?>) ro).get("entry");
            if (baseline == null || s.length() > baseline.length()) baseline = s;
        }
        assertNotNull("truth 非空", baseline);
        System.out.println("[q3-strparam] baseline(max len)='" + baseline + "' len=" + baseline.length());

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.strparamconstruct", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);

            long appBase = rt.appBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();
            long heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            Backend backend = faee.backend();

        // 只录一次基线现场
        final String baselineFinal = baseline;
        final DartVmRuntime.InvokeResult[] normal = new DartVmRuntime.InvokeResult[1];
        CapturedFrame frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                () -> normal[0] = rt.invokeClosureWithArgs("_parseEntry", baselineFinal));
            assertNull("基线调用不能报错", normal[0] == null ? "null" : normal[0].error);
            assertTrue("必须录到现场", frame.valid());

            long dataAddr = findBytes(backend, heapBase, baseline.getBytes(StandardCharsets.UTF_8));
            assertTrue("必须找到 String data 区", dataAddr > 0);
            long headField = readU64(backend, dataAddr - 16);
            System.out.printf("[q3-strparam] baseline data@0x%x lenField=0x%x headField=0x%x%n",
                    dataAddr, readU64(backend, dataAddr - 8), headField);

            // 全部 truth 输入：只改 data + length，回放，对齐真机（全程 0 次 Dart API）
            int passed = 0;
            for (Object ro : results) {
                Map<?, ?> row = (Map<?, ?>) ro;
                String input = (String) row.get("entry");
                Map<?, ?> exp = (Map<?, ?>) row.get("expected");
                assertTrue("目标不能长于基线: " + input, input.length() <= baseline.length());

                backend.mem_write(dataAddr, input.getBytes(StandardCharsets.UTF_8));
                backend.mem_write(dataAddr - 8, u64((long) input.length() << 1));

                ReplayResult r = AotDirectEntryExecutor.replay(backend, frame, MAX_INSNS);
                assertTrue("回放不得异常/越界 " + input + ": " + r, r.ok());
                assertEquals("必须停在 ret " + input, frame.ret, r.endPc);
                assertTrue("X0 必须 tagged " + input, (r.endX0 & 1L) == 1L);
                assertEquals("对象头字段未被破坏 " + input, headField, readU64(backend, dataAddr - 16));

                DartVmRuntime.ChangelogFields f = rt.decodeChangelogEntryAt(r.endX0);
                int expCat = ((Number) exp.get("category")).intValue();
                int expBreak = ((Number) exp.get("breaking")).intValue();
                String expText = (String) exp.get("text");
                List<?> expScopes = (List<?>) exp.get("scopes");
                boolean ok = f.categoryValue == expCat && f.breakingValue == expBreak
                        && expText.equals(f.text) && f.scopesLength == expScopes.size()
                        && expScopes.equals(f.scopesItems);
                if (ok) passed++;
                System.out.printf("[q3-strparam] %-32s len=%d insns=%d cat=%d/%d text=%s/%s pass=%s%n",
                        input, input.length(), r.insns, f.categoryValue, expCat, f.text, expText, ok);
            }
            System.out.println("[q3-strparam] STRING PARAM CONSTRUCT MATRIX " + passed + "/" + results.size());
            assertEquals("String 参数从零构造必须全部对齐真机 truth", results.size(), passed);
        }
    }

    private static long findBytes(Backend backend, long heapBase, byte[] needle) {
        long chunk = 0x100000;
        for (long addr = heapBase; addr < heapBase + 0x2000000; addr += chunk) {
            byte[] mem;
            try {
                mem = backend.mem_read(addr, chunk);
            } catch (Throwable t) {
                continue;
            }
            outer:
            for (int i = 0; i + needle.length <= mem.length; i++) {
                for (int j = 0; j < needle.length; j++) {
                    if (mem[i + j] != needle[j]) continue outer;
                }
                return addr + i;
            }
        }
        return -1;
    }

    private static long readU64(Backend backend, long addr) {
        byte[] m = backend.mem_read(addr, 8);
        long v = 0;
        for (int i = 0; i < 8; i++) v |= (m[i] & 0xFFL) << (8 * i);
        return v;
    }

    private static byte[] u64(long v) {
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) b[i] = (byte) (v >>> (8 * i));
        return b;
    }
}
