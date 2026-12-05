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
 * U11 执行层跨版本验证：eBay Motors（Dart 3.6.2）独立 VM 内真实初始化 + 函数调用。
 *
 * 与 LocalSend（Dart 3.11.5）对照的语义不变量：
 *   - 关卡 A：Dart_Initialize 返回 NULL（params version 必须为 0x8，不是 0x9）
 *   - dart:_compact_hash::_newEmpty 返回空 Map，ToString="{}"
 *   - dart:math::max 参数敏感：max(3,7)=7、max(10,2)=10
 *
 * eBay 真机 oracle：Pixel 6 上用同一份 .vm.json 生成的 3.6.2 版 faee_host 采集
 * （host/ebay_e9*_raw.log、unicorn_poc/u9_out/ebay_truth.json）：_newEmpty 的
 * cid / ToString / 返回对象 0x20 字节逐字节一致，max 返回值一致。
 *
 * 诚实边界：真机只用于一次性采集 truth 与定位偏移；运行期 0 真机依赖。
 * SO 二进制不入库；干净 checkout 缺文件时跳过。
 */
public class U11CrossVersionRuntimeTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.ebay.vm.json", "../flutter-aot-inspector/profiles/ebay-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.ebay.flutter", "../analysis/ebaymotors/lib/arm64-v8a/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.ebay.app", "../analysis/ebaymotors/lib/arm64-v8a/libapp.so"));
    private static final Path TRUTH = Paths.get(System.getProperty(
            "faee.ebay.truth", "../unicorn_poc/u9_out/ebay_truth.json"));

    @Test
    public void testEbayStandaloneVmCrossVersion() throws Exception {
        assumeTrue("vm.json 不在，跳过: " + VM_JSON, Files.exists(VM_JSON));
        assumeTrue("libflutter.so 不在，跳过: " + FLUTTER, Files.exists(FLUTTER));
        assumeTrue("libapp.so 不在，跳过: " + LIBAPP, Files.exists(LIBAPP));

        VmOffsets off = VmOffsets.load(VM_JSON);
        assertEquals("eBay 3.6.2 必须用 version=8，否则 Dart_Initialize 报 Invalid version",
                8, off.initializeParamsVersion());

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.crossversion.ebay", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries(); // 不匹配会抛异常（sha256 绑定 profile）
            rt.loadLibraries();
            assertTrue("Dart_Initialize 指纹必须一致", rt.verifyInitFingerprint());
            rt.patchFlags();

            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.println("[u11-cross] eBay 3.6.2 关卡 A: " + gate);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);
            assertTrue("8GiB mmap 拦截必须真实发生", gate.largeMmapIntercepted > 0);

            // 真机 truth（一次性采集，非本测试现场生成）
            assertTrue("真机 truth 文件缺失: " + TRUTH, Files.exists(TRUTH));
            Map<String, Object> truthDoc = Json.parseObject(Files.readString(TRUTH));
            Map<String, Object> emptyTruth = null, max37Truth = null, max102Truth = null;
            for (Object o : (List<?>) truthDoc.get("cases")) {
                Map<String, Object> c = (Map<String, Object>) o;
                String n = (String) c.get("name");
                if ("_newEmpty".equals(n)) emptyTruth = c;
                if ("max(3,7)".equals(n)) max37Truth = c;
                if ("max(10,2)".equals(n)) max102Truth = c;
            }
            assertNotNull("truth 缺 _newEmpty", emptyTruth);
            assertNotNull("truth 缺 max(3,7)", max37Truth);
            assertNotNull("truth 缺 max(10,2)", max102Truth);

            DartVmRuntime.InvokeResult empty = rt.invokeClosure("_newEmpty");
            System.out.println("[u11-cross] _newEmpty: " + empty);
            assertNotNull(empty);
            assertNull("不能有错误: " + empty.error, empty.error);
            assertEquals("真机 cid", ((Number) emptyTruth.get("cid")).intValue(), empty.cid);
            assertEquals("真机 ToString", emptyTruth.get("tostring"), empty.toString);
            assertEquals("真机返回对象 0x20 字节",
                    ((String) emptyTruth.get("raw_obj_hex")).replace(" ", ""), empty.rawObjHex);

            DartVmRuntime.InvokeResult a = rt.invokeClosureWithArgs("max", 3, 7);
            DartVmRuntime.InvokeResult b = rt.invokeClosureWithArgs("max", 10, 2);
            System.out.println("[u11-cross] max(3,7)=" + a + " max(10,2)=" + b);
            assertEquals("真机 max(3,7)", max37Truth.get("tostring"), a.toString);
            assertEquals("真机 max(10,2)", max102Truth.get("tostring"), b.toString);

            System.out.println("[u11-cross] 与真机 oracle 逐字段一致；账本 clean=" + rt.ledger().report());
        }
    }
}
