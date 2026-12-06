package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/**
 * Q1（null_ 无符号恢复）替代路线验证：压缩指针 heapBase 不再需要 null_ 哨兵地址。
 *
 * 两条候选路线，都与 profile 的 null_ 哨兵推出的 heapBase 逐值对比（诊断才读哨兵）：
 *  1) API 对象指针：Dart_NewStringFromCString 造对象，取对象指针高 32 位；
 *     但会多占堆 0x20，改变后续对象地址（oracle raw 4902c802 -> 6902c802），故不作主链。
 *  2) 8GiB reserve 基址：模拟器自己拦截 compressed-heap mmap 的 lastAddr，
 *     零符号依赖、零 Dart 对象分配，不污染堆布局 —— 主链消融采用此路线。
 *
 * 主链「完全不读 null_ 仍跑通完整调用链」由 FAEE_ABLATION=nullsentinel 下的
 * U11CrossVersionRuntimeTest 验证（oracle 逐字段一致），本类只负责等价性断言。
 */
public class NullSentinelAblationTest {

    private static final Path LOCALSEND_JSON = Paths.get(System.getProperty(
            "faee.vm.json", "../flutter-aot-inspector/profiles/localsend-arm64.vm.json"));
    private static final Path LOCALSEND_FLUTTER = Paths.get(System.getProperty(
            "faee.vm.flutter", "../extract/elf/libflutter.so"));
    private static final Path LOCALSEND_APP = Paths.get(System.getProperty(
            "faee.vm.app", "../extract/elf/libapp.so"));

    private static final Path EBAY_JSON = Paths.get(System.getProperty(
            "faee.ebay.vm.json", "../flutter-aot-inspector/profiles/ebay-arm64.vm.json"));
    private static final Path EBAY_FLUTTER = Paths.get(System.getProperty(
            "faee.ebay.flutter", "../analysis/ebaymotors/lib/arm64-v8a/libflutter.so"));
    private static final Path EBAY_APP = Paths.get(System.getProperty(
            "faee.ebay.app", "../analysis/ebaymotors/lib/arm64-v8a/libapp.so"));

    @Test
    public void localsendHeapBaseWithoutSentinel() throws Exception {
        run("localsend", LOCALSEND_JSON, LOCALSEND_FLUTTER, LOCALSEND_APP);
    }

    @Test
    public void ebayHeapBaseWithoutSentinel() throws Exception {
        run("eBay", EBAY_JSON, EBAY_FLUTTER, EBAY_APP);
    }

    private static void run(String tag, Path json, Path flutter, Path app) throws Exception {
        assumeTrue("vm.json 不在，跳过: " + json, Files.exists(json));
        assumeTrue("libflutter.so 不在，跳过: " + flutter, Files.exists(flutter));
        assumeTrue("libapp.so 不在，跳过: " + app, Files.exists(app));

        VmOffsets off = VmOffsets.load(json);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.unidbg.nullsentinel." + tag, true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, flutter, app, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue("Dart_Initialize 指纹必须一致", rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            String report = rt.heapBaseFromNewString();
            System.out.println("[null-sentinel] " + tag + " API对象路线: " + report);
            assertTrue("heapBase 必须由 API 对象推出且与哨兵一致: " + report,
                    report.contains("equal=true"));

            // 路线 2：模拟器自己分配的 8GiB reserve 基址必须与哨兵等价（零副作用主链来源）。
            String reserveReport = rt.heapBaseReserveComparison();
            System.out.println("[null-sentinel] " + tag + " reserve路线: " + reserveReport);
            assertTrue("8GiB reserve 基址必须与 null_ 哨兵推出的 heapBase 一致: " + reserveReport,
                    reserveReport.contains("equal=true"));
        }
    }
}
