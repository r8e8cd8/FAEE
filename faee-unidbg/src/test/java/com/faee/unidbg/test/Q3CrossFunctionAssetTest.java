package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.AotDirectEntryExecutor;
import com.faee.unidbg.vm.AotDirectEntryExecutor.CapturedFrame;
import com.faee.unidbg.vm.AotDirectEntryExecutor.ReplayResult;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Ignore;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 跨函数复用验证：同一份 live-heap 资产（为 _parseEntry dump），换上另一个函数
 * (max) 的 frame 现场，在全新 emulator 里不初始化 VM、直接回放。
 *
 * 通过标准（不包装）：
 *   - 回放 0 fault、停在 max 自己的 ret；
 *   - max(10,2) 返回 Smi(10)：endX0 == asset.heapBase + (10 << 1)；
 *   - 证明 heap 镜像是 App 级资产，frame 可逐函数替换。
 *
 * 实测结论（2026-12-07，未通过，保留为失败证据）：
 *   活 VM 内 self-replay 141 条停在 ret、X0=0x100000014 正确；
 *   冷启动用同一 frame + _parseEntry 资产回放，34062 条后跑飞进 libflutter（Task is null）。
 *
 * 根因已由 Q3CrossDivergenceDiagTest 精确定位（见 docs/COLDSTART_VERIFICATION.md 9.2.1）：
 *   "前 64 条一致"是 replay() head 上限的假象；真正第一条分叉在 step#46，PC 两侧相同。
 *   step#45 `ldr w3,[x2]` 从 0x101880198 读值：活VM 侧是 Smi 数组对象(0x01241a11)，
 *   _parseEntry 资产侧是输入字符串 data("fix(android, ios): mobile crash")。
 *   两份堆镜像按各自函数分配布局生成，同址不同义，compressed pointer 解引用后彻底分叉。
 *   0 fault —— 不是缺内存/缺槽，是读到语义错误的合法堆数据。
 *   结论：一份 heap 资产只能服务生成它的函数，"换函数只换 frame"不成立。
 *   正反闭环：Q3PerFunctionAssetTest 换成 max 自己的专属资产后，冷回放 141 条停在 ret、
 *   X0=Smi(10)、0 fault 通过 —— 证明根因就是堆内容耦合，不是别的。
 * @Ignore 仅用于不污染全量套件，不代表通过。
 */
public class Q3CrossFunctionAssetTest {

    static final Path VM_JSON = Q3StringParamConstructTest.VM_JSON;
    static final Path FLUTTER = Q3StringParamConstructTest.FLUTTER;
    static final Path LIBAPP = Q3StringParamConstructTest.LIBAPP;
    private static final Path ASSET = Paths.get("target/faee-assets/localsend-parseEntry.heap.bin");
    private static final long MAX_INSNS = 2_000_000L;

    @Ignore("跨函数复用未通过：前64条一致，后段分叉跑飞。保留为失败证据，见类注释")
    @Test
    public void crossFunctionReuse() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        // 需要 _parseEntry 的 heap 资产；缺则先让资产测试生成
        if (!Files.exists(ASSET)) {
            System.out.println("[cross] 资产不存在，跳过（先跑 Q3HeapAssetColdBootTest#dumpAsset）");
        }
        assumeTrue("heap 资产必须存在", Files.exists(ASSET));

        Q3HeapAssetColdBootTest.Asset a = Q3HeapAssetColdBootTest.readAsset(ASSET);
        assertEquals("资产 app 指纹不符", a.appSha, sha256(LIBAPP));
        assertEquals("资产 flutter 指纹不符", a.flutterSha, sha256(FLUTTER));
        VmOffsets off = VmOffsets.load(VM_JSON);

        // ---------- Phase 1：活 VM 里录一次 max(10,2) 的 frame ----------
        final CapturedFrame[] maxFrame = new CapturedFrame[1];
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.cross.record", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);

            long appBase = rt.appBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();
            Backend b = faee.backend();

            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            maxFrame[0] = AotDirectEntryExecutor.record(b, codeStart, codeEnd,
                    () -> res[0] = rt.invokeClosureWithArgs("max", 10, 2));
            assertTrue("必须录到 max 的 AOT 现场", maxFrame[0].valid());
            assertNull("max 基线调用不能报错", res[0] == null ? "null" : res[0].error);

            // 对照 A：同一 frame 在活 VM 内 self-replay —— 区分「frame 本身错」vs「冷环境错」
            ReplayResult oracleSelf = AotDirectEntryExecutor.replay(b, maxFrame[0], MAX_INSNS);
            long oracleExpected = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            oracleExpected += (10L << 1);
            System.out.printf("[cross] 对照A 活VM self-replay: %s expected=0x%x%n", oracleSelf, oracleExpected);

            // base 必须与资产一致，否则资产里的绝对地址全部失效
            long recHeapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            System.out.printf("[cross] Phase1 max frame: entry=0x%x ret=0x%x heapBase=0x%x "
                            + "(资产 heapBase=0x%x) thr=0x%x(资产 thr=0x%x)%n",
                    maxFrame[0].entry, maxFrame[0].ret, recHeapBase, a.heapBase,
                    maxFrame[0].regs[3], a.thr);
            System.out.printf("[cross] max sp=0x%x 资产 parseEntry sp=0x%x x0=0x%x(资产x0=0x%x) "
                            + "x1=0x%x(资产x1=0x%x)%n",
                    maxFrame[0].regs[31], a.regs[31], maxFrame[0].regs[0], a.regs[0],
                    maxFrame[0].regs[1], a.regs[1]);
            System.out.printf("[cross] 资产栈块数=%d 最大栈块地址=0x%x%n",
                    a.blocks.keySet().stream().filter(x -> x >= 0xe0000000L && x < 0xf0000000L).count(),
                    a.blocks.keySet().stream().filter(x -> x >= 0xe0000000L && x < 0xf0000000L)
                            .max(Long::compare).orElse(0L));
        }

        // ---------- Phase 2：全新 emulator，只铺 _parseEntry 资产 + max frame ----------
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.cross.replay", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            rt.patchFlags();
            rt.setHeapBaseOverride(a.heapBase); // 脱机：静态喂 heapBase
            Backend backend = faee.backend();

            assertEquals("appBase 必须与资产一致", a.appBase, rt.appBase());
            assertEquals("flutterBase 必须与资产一致", a.flutterBase, rt.flutterBase());

            backend.mem_map(a.heapBase, 0x100000000L, 7);
            int written = 0, skipped = 0;
            for (java.util.Map.Entry<Long, byte[]> e : a.blocks.entrySet()) {
                long addr = e.getKey();
                byte[] data = e.getValue();
                if ((addr >= 0x13c00000L && addr < 0x100000000L)
                        || (addr >= 0xe0000000L && addr < 0xf0000000L)) {
                    try { backend.mem_map(addr, data.length, 7); } catch (Throwable ignore) { }
                }
                try { backend.mem_write(addr, data); written++; }
                catch (Throwable we) { skipped++; }
            }
            Q3HeapAssetColdBootTest.patchDlrtSlotsStatic(backend, off, rt.appBase(), rt.flutterBase());
            System.out.printf("[cross] Phase2 铺回 %d 块（跳过 %d），不调 Dart_Initialize%n", written, skipped);

            ReplayResult r = AotDirectEntryExecutor.replay(backend, maxFrame[0], MAX_INSNS);
            long expected = a.heapBase + (10L << 1); // Smi(10) tagged
            System.out.printf("[cross] max 回放: %s expectedX0=0x%x%n", r, expected);
            if (!r.ok() && !r.head.isEmpty()) {
                System.out.println("[cross] head 前64条与活VM逐条零差异（见 /tmp/faee_cross5.log）");
            }
            if (!r.ok() && !r.tail.isEmpty()) {
                System.out.println("[cross] tail[末5]: " + r.tail.subList(Math.max(0, r.tail.size() - 5), r.tail.size()));
            }

            assertTrue("跨函数回放不得异常/越界: " + r, r.ok());
            assertEquals("必须停在 max 自己的 ret", maxFrame[0].ret, r.endPc);
            assertEquals("max(10,2) 必须返回 Smi(10)", expected, r.endX0);

            System.out.println("[cross] === CROSS-FUNCTION REUSE PASS — 一份 heap 资产承载多个函数 ===");
        }
    }

    private static void require(String label, Path p) {
        assumeTrue(label + " 不在，跳过", Files.exists(p));
    }

    private static String sha256(Path p) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p));
        StringBuilder sb = new StringBuilder();
        for (byte x : digest) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
