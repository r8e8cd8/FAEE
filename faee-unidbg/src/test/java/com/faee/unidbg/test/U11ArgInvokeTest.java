package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.json.Json;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;

import static org.junit.Assert.*;

/**
 * U11 第三阶段：在独立 Dart VM 内传入自定义实参调用闭包，验证返回值确实随参数变化。
 *
 * 纪律：不伪造 handle、不伪造返回值；任何失败都如实打印，测试断言只针对真实结果。
 */
public class U11ArgInvokeTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.vm.json", "../flutter-aot-inspector/profiles/localsend-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.vm.flutter", "../extract/elf/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.vm.app", "../extract/elf/libapp.so"));

    private static void require(String label, Path p) {
        assertTrue(label + " 不存在: " + p.toAbsolutePath(), Files.exists(p));
    }

    /**
     * 零参数叶子 + 一个实参：Dart 应精确报 "Tried calling: _emptyPatterns(\"z:\")"
     * 且 "Found: _emptyPatterns()"。这两个字符串同时证明：
     *   ① 我们用 Dart_NewStringFromCString 构造的 String handle 真实抵达 Dart 调用点；
     *   ② 参数个数被 Dart 正确计数（不是被吞掉、不是伪造成功）。
     *
     * 注意：U9 truth 里的 "z:" 是 E25 现场寄存器字符串常量，不是叶子实参；
     * 叶子是零参数函数（Dart 官方报错的签名已证实）。
     */
    /**
     * E12 结论：_parseEntry 内部走 RegExp AOT 路径会触发 object.cc:9223 Fn::CreateNameArray UNREACHABLE；
     * 真机解法是置 FLAG_interpret_irregexp=1 走解释执行。Java 侧 patchFlags 已实现该 flag，
     * 这里用 interpretIrregexp=true 复现真机修复，先看返回对象能否解码。
     */
    @Test
    public void testParseEntryWithIrregexp() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        System.out.println("[u11-arg] === _parseEntry + interpret_irregexp=1（E12 修复）===");
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.irregexp", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.println("[u11-arg] 关卡 A: " + gate);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            DartVmRuntime.InvokeResult r = rt.invokeClosureWithArgs(
                    "_parseEntry", "feat: add dark mode");
            System.out.println("[u11-arg] _parseEntry(feat: add dark mode) = " + r);
            assertNull("_parseEntry 在 irregexp=1 下不应报错: " + r.error, r.error);
            assertNotNull("ToString 必须是真实 ChangelogEntry", r.toString);
            assertTrue("ToString 必须是 ChangelogEntry 实例: " + r.toString,
                    r.toString.contains("ChangelogEntry"));

            DartVmRuntime.ChangelogFields f = rt.decodeChangelogEntry(r);
            System.out.println("[u11-arg] 字段解码 = " + f);

            // 与真机 truth_feat.json 逐字段比对（E13 真机 dump，非推测）。
            Map<String, Object> truth = Json.parseObject(Files.readString(
                    Paths.get("../unicorn_poc/u9_out/truth_feat.json")));
            int truthCat = ((Number) ((Map<?, ?>) truth.get("category")).get("value")).intValue();
            int truthScopes = ((Number) ((Map<?, ?>) truth.get("scopes")).get("length")).intValue();
            int truthBreaking = ((Number) ((Map<?, ?>) truth.get("breaking")).get("value")).intValue();
            String truthText = (String) ((Map<?, ?>) truth.get("text")).get("value");

            assertEquals("category.value 必须与真机一致", truthCat, f.categoryValue);
            assertEquals("scopes.length 必须与真机一致", truthScopes, f.scopesLength);
            assertEquals("breaking.value 必须与真机一致", truthBreaking, f.breakingValue);
            assertEquals("text 必须与真机一致", truthText, f.text);
            System.out.printf("[u11-arg] TRUTH-FEAT PASS: category=%d scopes=%d breaking=%d text=%s%n",
                    f.categoryValue, f.scopesLength, f.breakingValue, f.text);
        }
    }

    /**
     * 9 组 String 实参 → 堆分配型业务函数 _parseEntry → ChangelogEntry 四字段，
     * 与真机 e2e_validation_report.json 的 expected 逐字段比对（全在同一个 VM，避免重复初始化）。
     */
    @Test
    public void testParseEntryTruthMatrix() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        Map<String, Object> report = Json.parseObject(Files.readString(
                Paths.get("../flutter-aot-inspector/e2e_validation_report.json")));
        java.util.List<?> results = (java.util.List<?>) report.get("results");

        System.out.println("[u11-arg] === _parseEntry 9 组真机 truth 矩阵（interpret_irregexp=1）===");
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.truthmatrix9", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            int passed = 0;
            for (Object ro : results) {
                Map<?, ?> row = (Map<?, ?>) ro;
                String input = (String) row.get("entry");
                Map<?, ?> exp = (Map<?, ?>) row.get("expected");
                int expCat = ((Number) exp.get("category")).intValue();
                int expBreak = ((Number) exp.get("breaking")).intValue();
                String expText = (String) exp.get("text");
                java.util.List<?> expScopes = (java.util.List<?>) exp.get("scopes");

                DartVmRuntime.InvokeResult r = rt.invokeClosureWithArgs("_parseEntry", input);
                DartVmRuntime.ChangelogFields f = r.error == null
                        ? rt.decodeChangelogEntry(r) : new DartVmRuntime.ChangelogFields();
                boolean ok = r.error == null
                        && f.categoryValue == expCat
                        && f.breakingValue == expBreak
                        && expText.equals(f.text)
                        && f.scopesLength == expScopes.size()
                        && expScopes.equals(f.scopesItems);
                if (ok) {
                    passed++;
                }
                System.out.printf("[u11-arg] %-32s cat=%d/%d brk=%d/%d text=%s/%s scopes=%s/%s pass=%s err=%s%n",
                        input, f.categoryValue, expCat, f.breakingValue, expBreak,
                        f.text, expText, f.scopesItems, expScopes, ok, r.error);
            }
            System.out.println("[u11-arg] PARSE-TRUTH MATRIX " + passed + "/" + results.size());
            assertEquals("_parseEntry 9 组 truth 必须全过", results.size(), passed);
        }
    }

    @Test
    public void testZeroArgLeafRejectsExtraArg() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        System.out.println("[u11-arg] === 零参数叶子拒绝多余实参（证明 String 参数抵达）===");
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.argreject", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            DartVmRuntime.InvokeResult r = rt.invokeClosureWithArgs("_emptyPatterns", "z:");
            System.out.println("[u11-arg] _emptyPatterns(z:) = " + r);
            assertNotNull("必须真实返回（含错误）", r.error);
            assertTrue("Dart 必须看到我们传入的实参 z:：\n" + r.error,
                    r.error.contains("Tried calling: _emptyPatterns(\"z:\")"));
            assertTrue("Dart 必须识别叶子为零参数函数：\n" + r.error,
                    r.error.contains("Found: _emptyPatterns()"));
        }
    }

    @Test
    public void testArgSensitiveClosures() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        System.out.println("[u11-arg] === 独立 VM 带参数闭包调用诊断 ===");
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.arg", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.println("[u11-arg] 关卡 A: " + gate);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            // max：dart:math 的 max<T extends num>，参数敏感，应返回较大者。
            // 断言"真实返回值随实参变化且符合 Dart 语义"——这是参数传递生效的直接证据。
            DartVmRuntime.InvokeResult a = rt.invokeClosureWithArgs("max", 3, 7);
            DartVmRuntime.InvokeResult b = rt.invokeClosureWithArgs("max", 10, 2);
            System.out.println("[u11-arg] max(3,7)  = " + a);
            System.out.println("[u11-arg] max(10,2) = " + b);
            assertEquals("max(3,7) 必须返回 7", "7", a.toString);
            assertEquals("max(10,2) 必须返回 10", "10", b.toString);
            assertNull("max(3,7) 不能有错误", a.error);
            assertNull("max(10,2) 不能有错误", b.error);

            System.out.println("[u11-arg] 执行步骤尾部:");
            java.util.List<String> steps = rt.steps();
            for (int i = Math.max(0, steps.size() - 20); i < steps.size(); i++) {
                System.out.println("  " + steps.get(i));
            }
            System.out.println("[u11-arg] 补环境账本:\n" + rt.ledger().report());
        }
    }
}
