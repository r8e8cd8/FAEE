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
 * 闲鱼（Dart 2.19.6）符号错位边界的【可执行记录】—— 不是关卡 A 通过证明。
 *
 * 2026-12-05 实测证据：
 *   - 官方 symbols.zip 的 2.19.6 libflutter.so（153MB，带符号）与 APK 内 libflutter.so（10MB）
 *     sha256 不同、代码段布局不同；虽同为 2.19.6，但属不同构建。
 *   - 符号表给出 Dart_Initialize@0x818a90：在符号化 SO 里确为入口（检查 version==7，
 *     调 Dart::Init）；在 APK 内 SO 的同一地址却是另一个函数的中间（cbnz/bl/ret）。
 *     按该地址跳过去立即返回 -1、svc=0，根本没有进入 VM 初始化路径。
 *   - 因此 U11 依赖官方符号包的静态偏移路线在闲鱼上失效。这是通用性的真实边界，
 *     不伪造通过、不把 -1 解释成别的成功。
 *
 * 本测试断言两件事：配置生成正确（version=7 / DLRT 全 0），以及已知阻塞可复现。
 * SO 二进制不入库；干净 checkout 缺文件时跳过。
 */
public class U11IdlefishRuntimeTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.idlefish.vm.json", "../flutter-aot-inspector/profiles/idlefish-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.idlefish.flutter", "../analysis/idlefish/lib/arm64-v8a/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.idlefish.app", "../analysis/idlefish/lib/arm64-v8a/libapp.so"));

    @Test
    public void testIdlefishSymbolMisalignmentBlocker() throws Exception {
        assumeTrue("vm.json 不在，跳过: " + VM_JSON, Files.exists(VM_JSON));
        assumeTrue("libflutter.so 不在，跳过: " + FLUTTER, Files.exists(FLUTTER));
        assumeTrue("libapp.so 不在，跳过: " + LIBAPP, Files.exists(LIBAPP));

        // 配置生成正确：Dart 2.19.6 官方 dart_api.h 宏为 0x7，DLRT 是 3.x 机制故全 0。
        VmOffsets off = VmOffsets.load(VM_JSON);
        assertEquals("闲鱼 Dart 2.19.6 必须用 version=7（官方 dart_api.h 宏）",
                7, off.initializeParamsVersion());
        long[] dlrt = off.dlrtSlots();
        assertNotNull(dlrt);
        assertEquals("Dart 2.19.6 无 DLRT，槽位数仍为 3", 3, dlrt.length);
        for (int i = 0; i < dlrt.length; i++) {
            assertEquals("Dart 2.19.6 的 DLRT 槽必须为 0（缺失跳过，不伪造地址）", 0L, dlrt[i]);
        }

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.idlefish", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries(); // sha256 与 profile 绑定，校验的是 APK 内真实 SO
            rt.loadLibraries();

            // 指纹不符 = 符号化 SO 与 APK SO 代码不对齐的直接证据，不是配置错误。
            assertFalse("符号化 2.19.6 SO 与 APK 内 SO 代码段不同，指纹必然不符",
                    rt.verifyInitFingerprint());
            rt.patchFlags();

            DartVmRuntime.GateAResult gate = rt.callDartInitialize(3_000_000);
            System.out.println("[u11-idlefish] 已知阻塞，关卡 A 实测: " + gate);
            assertFalse("符号错位下关卡 A 必然失败（已知阻塞，不宣称通过）", gate.passed);
            assertEquals("错误地址跳到别的函数，未进入初始化路径，svc 应为 0",
                    0L, gate.svcCount);
            assertNotEquals("Dart_Initialize 返回非 NULL 错误值", 0L, gate.errorPtr);
            System.out.println("[u11-idlefish] 结论：官方 symbols.zip 与 APK 内 libflutter.so "
                    + "不同构建，静态符号偏移不可移植；闲鱼关卡 A 未通过。");
        }
    }
}
