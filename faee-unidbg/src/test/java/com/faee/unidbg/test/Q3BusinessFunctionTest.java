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

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * Q3' 边界突破：复杂业务函数（堆分配 / 多 basic block / RegExp 解释执行）
 * 脱离 Dart API 直接回放 AOT 机器码，且返回对象对齐真机 truth。
 *
 * 目标：localsend 的 _parseEntry(String) -> ChangelogEntry。
 * 每个输入都走「正常调用录现场 → 写回现场 → emu_start 到自身 ret → 解码返回 X0」，
 * 全程 0 次 Dart_* API；解码结果与 flutter-aot-inspector/e2e_validation_report.json
 * 的真机 expected 逐字段比对。用多组输入证明不是单一输入的巧合。
 *
 * 用 extract/elf 下的 localsend 二进制（SHA 与 localsend-arm64.vm.json 匹配）。
 */
public class Q3BusinessFunctionTest {

    static final Path VM_JSON = Paths.get(System.getProperty(
            "faee.ls.vm.json", "../flutter-aot-inspector/profiles/localsend-arm64.vm.json"));
    static final Path FLUTTER = Paths.get(System.getProperty(
            "faee.ls.flutter", "../extract/elf/libflutter.so"));
    static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.ls.app", "../extract/elf/libapp.so"));
    private static final Path TRUTH = Paths.get("../flutter-aot-inspector/e2e_validation_report.json");
    private static final long MAX_INSNS = 2_000_000L;

    private static void require(String label, Path p) {
        assumeTrue(label + " 不在，跳过: " + p.toAbsolutePath(), Files.exists(p));
    }

    @Test
    public void directReplayBusinessFunctionMatrix() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        require("truth", TRUTH);
        VmOffsets off = VmOffsets.load(VM_JSON);

        Map<String, Object> report = Json.parseObject(Files.readString(TRUTH));
        List<?> results = (List<?>) report.get("results");

        // _parseEntry 走 RegExp，需 interpretIrregexp=true（与 U11ArgInvokeTest 一致）
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.business.matrix", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.println("[q3-biz] 关卡 A: " + gate);
            assertTrue("关卡 A 必须真实通过", gate.passed);

            long appBase = rt.appBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions")
                    + off.isoInstrSz();
            Backend backend = faee.backend();

            int passed = 0;
            for (Object ro : results) {
                Map<?, ?> row = (Map<?, ?>) ro;
                String input = (String) row.get("entry");
                Map<?, ?> exp = (Map<?, ?>) row.get("expected");
                int expCat = ((Number) exp.get("category")).intValue();
                int expBreak = ((Number) exp.get("breaking")).intValue();
                String expText = (String) exp.get("text");
                List<?> expScopes = (List<?>) exp.get("scopes");

                // 1) 正常调用录现场（仅用于录制，返回真值仅作对照）
                final DartVmRuntime.InvokeResult[] normal = new DartVmRuntime.InvokeResult[1];
                CapturedFrame frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                        () -> normal[0] = rt.invokeClosureWithArgs("_parseEntry", input));
                assertNull(input + " 正常调用不能报错: "
                        + (normal[0] == null ? null : normal[0].error),
                        normal[0] == null ? "null result" : normal[0].error);
                assertTrue(input + " 必须录到 AOT 现场", frame.valid());

                // 2) 脱离 Dart API 直接回放（只写回寄存器现场，不重置堆/VM）
                ReplayResult r = AotDirectEntryExecutor.replay(backend, frame, MAX_INSNS);
                assertNull(input + " 直接回放不应抛异常: " + r.error, r.error);
                assertTrue(input + " 直接回放不得有未映射访问: " + r.faults, r.faults.isEmpty());
                assertTrue(input + " 必须精确停在 AOT 自身 ret", r.stoppedAtRet);
                assertEquals(input + " 停靠 PC 必须是录制的 ret", frame.ret, r.endPc);

                // 3) 解码回放返回对象 X0（tagged pointer），与真机逐字段比对
                assertTrue(input + " 回放 X0 必须是 tagged 堆对象指针", (r.endX0 & 1L) == 1L);
                DartVmRuntime.ChangelogFields f = rt.decodeChangelogEntryAt(r.endX0);
                boolean ok = f.categoryValue == expCat
                        && f.breakingValue == expBreak
                        && expText.equals(f.text)
                        && f.scopesLength == expScopes.size()
                        && expScopes.equals(f.scopesItems);
                if (ok) {
                    passed++;
                }
                System.out.printf("[q3-biz] %-28s cat=%d/%d brk=%d/%d text=%s/%s scopes=%s/%s "
                                + "insns=%d faults=%d pass=%s%n",
                        input, f.categoryValue, expCat, f.breakingValue, expBreak,
                        f.text, expText, f.scopesItems, expScopes, r.insns, r.faults.size(), ok);
            }
            System.out.println("[q3-biz] DIRECT-REPLAY BUSINESS MATRIX " + passed + "/" + results.size());
            assertEquals("复杂业务函数直接回放必须全部对齐真机 truth", results.size(), passed);
        }
    }
}
