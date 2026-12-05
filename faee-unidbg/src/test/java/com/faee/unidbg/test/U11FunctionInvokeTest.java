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
import java.util.Objects;

import static org.junit.Assert.*;

/**
 * U11 第二阶段：在独立初始化的 Dart VM 内，用官方 Dart API 调用 U9 叶子函数。
 *
 * 纪律：本测试只打印真实结果；不把 prepareIsolate / Invoke 的失败伪装成通过。
 * 第一步先跑 `_emptyPatterns`（真机 truth：cid=86、ToString="{}"）。
 */
public class U11FunctionInvokeTest {

    private static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.vm.json", "../flutter-aot-inspector/profiles/localsend-arm64.vm.json"));
    private static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.vm.flutter", "../extract/elf/libflutter.so"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.vm.app", "../extract/elf/libapp.so"));

    private static void require(String label, Path p) {
        assertTrue(label + " 不存在: " + p.toAbsolutePath(), Files.exists(p));
    }

    @Test
    public void testProbeLibraries() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.libprobe", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            rt.patchFlags();
            assertTrue(rt.callDartInitialize(2_000_000).passed);
            String result = rt.probeLibraries(new String[]{
                    "dart:core",
                    "file:///main.dart",
                    "package:localsend_app/main.dart",
                    "package:intl/date_symbol_data_custom.dart",
                    "package:intl/src/plural_rules.dart",
                    "dart:_compact_hash"
            });
            System.out.println("[u11-fn] 库探测:\n" + result);
            assertNotNull(result);
        }
    }

    /** 四个 U9 叶子闭包：独立 VM 内调用结果与真机 truth 逐字段比对。 */
    @Test
    public void testLeafTruthMatrix() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        String[] names = {
                "_emptyPatterns",
                "_emptySymbols@939519251",
                "_sl_rule@1044013397",
                "_newEmpty@3099033"
        };
        String[] truthPaths = {
                "../unicorn_poc/u9_out/e2e_snap/truth.json",
                "../unicorn_poc/u9_out/e2e_snap_m0/truth.json",
                "../unicorn_poc/u9_out/e2e_snap_m1/truth.json",
                "../unicorn_poc/u9_out/e2e_snap_m2/truth.json"
        };

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.truthmatrix", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.println("[u11-fn] 关卡 A: " + gate);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            int passed = 0;
            System.out.println("[u11-fn] === 独立 VM 叶子 truth 矩阵 ===");
            for (int i = 0; i < names.length; i++) {
                Path tp = Paths.get(truthPaths[i]);
                require("truth " + names[i], tp);
                Map<String, Object> truth = Json.parseObject(Files.readString(tp));
                int truthCid = ((Number) truth.get("cid")).intValue();
                String truthRaw = ((String) truth.get("raw_obj_hex")).replace(" ", "");
                String truthTs = (String) truth.get("tostring");

                DartVmRuntime.InvokeResult r = rt.invokeClosure(names[i]);
                boolean ok = r.error == null && r.cid == truthCid
                        && truthRaw.equals(r.rawObjHex)
                        && Objects.equals(truthTs, r.toString);
                if (ok) {
                    passed++;
                }
                System.out.printf("[u11-fn] %-28s cid=%d/%d ts=%s/%s raw=%s pass=%s err=%s%n",
                        names[i], r.cid, truthCid, r.toString, truthTs,
                        truthRaw.equals(r.rawObjHex), ok, r.error);
            }
            System.out.println("[u11-fn] MATRIX " + passed + "/" + names.length);
            assertEquals("独立 VM 叶子 truth 必须 4/4", names.length, passed);
        }
    }

    @Test
    public void testInvokeEmptyPatterns() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        System.out.println("[u11-fn] === 独立 VM 函数级调用：_emptyPatterns ===");
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.invoke", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue("Dart_Initialize 指纹必须一致", rt.verifyInitFingerprint());
            rt.patchFlags();

            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.println("[u11-fn] 关卡 A: " + gate);
            assertTrue("关卡 A 必须真实通过: " + gate, gate.passed);

            // 叶子是 Closure 不是顶层方法；从 snapshot data 扫描真实 Closure 后走官方 Dart_InvokeClosure。
            DartVmRuntime.InvokeResult r = rt.invokeClosure("_newEmpty");
            System.out.println("[u11-fn] 结果: " + r);
            System.out.println("[u11-fn] 执行步骤尾部:");
            java.util.List<String> steps = rt.steps();
            for (int i = Math.max(0, steps.size() - 30); i < steps.size(); i++) {
                System.out.println("  " + steps.get(i));
            }
            System.out.println("[u11-fn] 补环境账本:\n" + rt.ledger().report());

            assertNotNull("结果对象必须生成", r);
        }
    }
}
