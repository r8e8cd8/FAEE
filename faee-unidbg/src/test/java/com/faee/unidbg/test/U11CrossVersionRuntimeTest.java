package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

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
 * 诚实边界：eBay 没有采集真机 oracle，因此这里断言的是**跨 Dart 版本语义一致性**
 * 与真实执行成功，不宣称逐字节真机 truth（cid/对象布局在不同 Dart 版本本来不同）。
 * SO 二进制不入库；干净 checkout 缺文件时跳过。
 */
public class U11CrossVersionRuntimeTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.ebay.vm.json", "../flutter-aot-inspector/profiles/ebay-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.ebay.flutter", "../analysis/ebaymotors/lib/arm64-v8a/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.ebay.app", "../analysis/ebaymotors/lib/arm64-v8a/libapp.so"));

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

            DartVmRuntime.InvokeResult empty = rt.invokeClosure("_newEmpty");
            System.out.println("[u11-cross] _newEmpty: " + empty);
            assertNotNull(empty);
            assertNull("不能有错误: " + empty.error, empty.error);
            assertEquals("{}", empty.toString);

            DartVmRuntime.InvokeResult a = rt.invokeClosureWithArgs("max", 3, 7);
            DartVmRuntime.InvokeResult b = rt.invokeClosureWithArgs("max", 10, 2);
            System.out.println("[u11-cross] max(3,7)=" + a + " max(10,2)=" + b);
            assertEquals("7", a.toString);
            assertEquals("10", b.toString);

            System.out.println("[u11-cross] 账本 clean=" + rt.ledger().report());
        }
    }
}
