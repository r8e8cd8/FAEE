package com.faee.unidbg.test;

import com.faee.unidbg.vm.VmOffsets;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 跨 Dart 版本通用性验收：VmOffsets 加载第三个 App（eBay Motors 3.6.2）的 .vm.json。
 *
 * 与 localsend-arm64.vm.json（3.11.5）不同，eBay 是 3.6.2：
 *   - 缺 DLRT_ExitIsolateGroupBoundIsolate 符号 -> 第 3 槽应为 0（可选降级，不伪造）
 *   - 偏移全部由官方符号包同源推导
 * 两个 SO 的 sha256 必须匹配 profile（证明配置绑定正确的二进制）。
 *
 * 路径可通过系统属性覆盖：
 *   -Dfaee.ebay.vm.json=... -Dfaee.ebay.flutter=... -Dfaee.ebay.app=...
 */
public class eBayVmOffsetsTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.ebay.vm.json", "../flutter-aot-inspector/profiles/ebay-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.ebay.flutter", "../analysis/ebaymotors/lib/arm64-v8a/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.ebay.app", "../analysis/ebaymotors/lib/arm64-v8a/libapp.so"));

    private static void require(String label, Path p) {
        assertTrue(label + " 不存在: " + p.toAbsolutePath(), Files.exists(p));
    }

    @Test
    public void testEbayProfileLoadsAcrossDartVersion() throws Exception {
        require("vm.json", VM_JSON);
        VmOffsets off = VmOffsets.load(VM_JSON);

        assertEquals("ebay-arm64", off.profileId());
        assertEquals("Dart 3.6.2 的 DART_INITIALIZE_PARAMS_CURRENT_VERSION=0x8",
                8, off.initializeParamsVersion());
        assertEquals("3.6.2 的 Dart_Initialize 偏移应来自官方符号包",
                0x99ed3cL, off.api("Dart_Initialize"));
        assertTrue("null_ sentinel 应为非零", off.sentinel("null_") != 0);
        assertTrue("flags 应解析", off.flag("initialized_") != 0);

        long[] dlrt = off.dlrtSlots();
        assertEquals(3, dlrt.length);
        assertTrue("DLRT_0/1 应存在", dlrt[0] != 0 && dlrt[1] != 0);
        assertEquals("3.6.2 无 DLRT_ExitIsolateGroupBoundIsolate，第 3 槽应为 0",
                0L, dlrt[2]);

        System.out.println("[ebay] VmOffsets OK (3.6.2): init=0x"
                + Long.toHexString(off.api("Dart_Initialize"))
                + " dlrt=[" + Long.toHexString(dlrt[0]) + ","
                + Long.toHexString(dlrt[1]) + "," + dlrt[2] + "]");
    }

    @Test
    public void testParamsVersionFollowsDartVersion() throws Exception {
        Path local = Paths.get("../flutter-aot-inspector/profiles/localsend-arm64.vm.json");
        require("localsend vm.json", local);
        assertEquals("Dart 3.11.5 的 DART_INITIALIZE_PARAMS_CURRENT_VERSION=0x9",
                9, VmOffsets.load(local).initializeParamsVersion());
    }

    @Test
    public void testEbaySha256Binding() throws Exception {
        require("vm.json", VM_JSON);
        // SO 是外部大文件（不入库）；干净 checkout 上缺文件时跳过，不让测试依赖未提交资产。
        assumeTrue("libflutter.so 不在，跳过 sha 校验: " + FLUTTER, Files.exists(FLUTTER));
        assumeTrue("libapp.so 不在，跳过 sha 校验: " + LIBAPP, Files.exists(LIBAPP));
        VmOffsets off = VmOffsets.load(VM_JSON);

        VmOffsets.ShaCheck flutter = off.verify("libflutter.so", FLUTTER);
        VmOffsets.ShaCheck app = off.verify("libapp.so", LIBAPP);
        assertTrue("libflutter.so 应提供 expected sha", flutter.checked);
        assertTrue("libapp.so 应提供 expected sha", app.checked);
        assertTrue("libflutter.so sha256: " + flutter, flutter.matched);
        assertTrue("libapp.so sha256: " + app, app.matched);
        System.out.println("[ebay] sha256 OK: " + flutter + " | " + app);
    }
}
