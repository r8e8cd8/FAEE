package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.json.Json;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * Q1 硬验收：profile 里完全没有 null_ 哨兵，独立 VM 仍跑通完整调用链并与真机 oracle 逐字段一致。
 *
 * 做法：读已提交的 ebay-arm64.vm.json，删掉整个 "sentinels" 对象，写到临时文件，
 * 用这份「无符号 profile」加载运行。heapBase 必须来自模拟器自己分配的 8GiB reserve 基址，
 * 不是任何 Dart 符号、也不是任何 Dart 对象。
 *
 * 这是「解决 Q1 -> 无符号接入闭环」的工程落地证据：null_ 不再是 profile 必需字段。
 * 真机 truth 仍为一次性采集产物，运行期 0 真机依赖。
 */
public class U11NoNullSentinelProfileTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.ebay.vm.json", "../flutter-aot-inspector/profiles/ebay-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.ebay.flutter", "../analysis/ebaymotors/lib/arm64-v8a/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.ebay.app", "../analysis/ebaymotors/lib/arm64-v8a/libapp.so"));
    private static final Path TRUTH = Paths.get(System.getProperty(
            "faee.ebay.truth", "../unicorn_poc/u9_out/ebay_truth.json"));

    @Test
    public void profileWithoutNullSentinelStillMatchesOracle() throws Exception {
        assumeTrue("vm.json 不在，跳过: " + VM_JSON, Files.exists(VM_JSON));
        assumeTrue("libflutter.so 不在，跳过: " + FLUTTER, Files.exists(FLUTTER));
        assumeTrue("libapp.so 不在，跳过: " + LIBAPP, Files.exists(LIBAPP));
        assumeTrue("truth 不在，跳过: " + TRUTH, Files.exists(TRUTH));

        // 从已提交 profile 派生一份「无 null_」版本，仅删除 sentinels 字段。
        Map<String, Object> doc = Json.parseObject(Files.readString(VM_JSON));
        assertNotNull("原 profile 应带 sentinels（用于确认删的是真字段）", doc.remove("sentinels"));
        Path stripped = Files.createTempFile("faee-no-null-sentinel-", ".vm.json");
        Files.writeString(stripped, Json.write(doc));

        VmOffsets off = VmOffsets.load(stripped);
        assertFalse("派生 profile 不得含 null_ 哨兵", off.hasSentinel("null_"));

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.no.nullsentinel", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue("Dart_Initialize 指纹必须一致", rt.verifyInitFingerprint());
            rt.patchFlags();

            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.println("[no-null-sentinel] 关卡 A: " + gate);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);
            assertTrue("8GiB reserve 必须真实发生（heapBase 来源）", gate.largeMmapAddr != 0);

            Map<String, Object> truthDoc = Json.parseObject(Files.readString(TRUTH));
            Map<String, Object> emptyTruth = null, max37Truth = null, max102Truth = null;
            for (Object o : (List<?>) truthDoc.get("cases")) {
                Map<String, Object> c = (Map<String, Object>) o;
                String n = (String) c.get("name");
                if ("_newEmpty".equals(n)) emptyTruth = c;
                if ("max(3,7)".equals(n)) max37Truth = c;
                if ("max(10,2)".equals(n)) max102Truth = c;
            }
            assertNotNull(emptyTruth);
            assertNotNull(max37Truth);
            assertNotNull(max102Truth);

            DartVmRuntime.InvokeResult empty = rt.invokeClosure("_newEmpty");
            System.out.println("[no-null-sentinel] _newEmpty: " + empty);
            assertNotNull(empty);
            assertNull("不能有错误: " + empty.error, empty.error);
            assertEquals(((Number) emptyTruth.get("cid")).intValue(), empty.cid);
            assertEquals(emptyTruth.get("tostring"), empty.toString);
            assertEquals("返回对象 raw 字节必须与真机一致（reserve 基址不污染堆）",
                    ((String) emptyTruth.get("raw_obj_hex")).replace(" ", ""), empty.rawObjHex);

            DartVmRuntime.InvokeResult a = rt.invokeClosureWithArgs("max", 3, 7);
            DartVmRuntime.InvokeResult b = rt.invokeClosureWithArgs("max", 10, 2);
            assertEquals(max37Truth.get("tostring"), a.toString);
            assertEquals(max102Truth.get("tostring"), b.toString);

            assertTrue("heapBase 来源必须是 8GiB reserve，不得是 null_ 哨兵: "
                            + rt.heapBaseSource(),
                    rt.heapBaseSource().contains("8GiB reserve"));
            System.out.println("[no-null-sentinel] 无 null_ profile 与真机 oracle 逐字段一致");
        } finally {
            Files.deleteIfExists(stripped);
        }
    }
}
