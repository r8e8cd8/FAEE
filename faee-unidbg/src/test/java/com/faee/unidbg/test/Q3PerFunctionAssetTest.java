package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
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
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 验证「每函数一份 heap 资产」务实路线：为 max(10,2) 单独 dump 一份 live-heap，
 * 在全新 emulator 里不调 Dart_Initialize、只铺这份专属资产 + 恢复 max frame 回放。
 *
 * 背景：Q3CrossDivergenceDiagTest 证明 _parseEntry 的资产不能承载 max（同址不同义的堆对象）。
 * 本测试是它的对照实验——若换成 max 自己的堆内容，冷回放就能通过，
 * 则说明「一份资产只服务一个函数」成立，脱机调用任意函数 = 每函数 dump 一次。
 *
 * 通过标准（不包装）：
 *   - 0 fault、停在 max 自己的 ret、X0 == 资产 heapBase + Smi(10)；
 *   - 全程只读 Phase1 落盘的资产，不触碰活 VM 初始化。
 */
public class Q3PerFunctionAssetTest {

    static final Path VM_JSON = Q3StringParamConstructTest.VM_JSON;
    static final Path FLUTTER = Q3StringParamConstructTest.FLUTTER;
    static final Path LIBAPP = Q3StringParamConstructTest.LIBAPP;
    private static final long MAX_INSNS = 2_000_000L;
    private static final long HEAP_LO = 0x0L, HEAP_HI = 0x200000000L;
    private static final long CHUNK = 0x100000L, SUB = 0x10000L;

    @Test
    public void maxWithOwnHeapAsset() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        VmOffsets off = VmOffsets.load(VM_JSON);

        Q3HeapAssetColdBootTest.Asset a = new Q3HeapAssetColdBootTest.Asset();
        final CapturedFrame[] frame = new CapturedFrame[1];

        // ---------- Phase 1：活 VM 调用 max，录 frame + dump 它自己的 live heap ----------
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.perfn.max.dump", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);

            Backend b = faee.backend();
            a.heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            a.appBase = rt.appBase();
            a.flutterBase = rt.flutterBase();
            long codeStart = a.appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = a.appBase + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();

            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            frame[0] = AotDirectEntryExecutor.record(b, codeStart, codeEnd,
                    () -> res[0] = rt.invokeClosureWithArgs("max", 10, 2));
            assertTrue("必须录到 max 的 AOT 现场", frame[0].valid());
            assertTrue("max 基线调用不能报错", res[0] == null || res[0].error == null);

            a.entry = frame[0].entry;
            a.ret = frame[0].ret;
            a.aotInsns = frame[0].aotInsns;
            System.arraycopy(frame[0].regs, 0, a.regs, 0, 34);
            a.thr = frame[0].regs[3];

            // 与 Q3HeapAssetColdBootTest 相同的两级扫描（稀疏页必须 64KB 细分）
            int nonzero = 0;
            for (long addr = HEAP_LO; addr < HEAP_HI; addr += CHUNK) {
                try { b.mem_read(addr, 8); } catch (Throwable e) { continue; }
                for (long sub = addr; sub < addr + CHUNK; sub += SUB) {
                    byte[] block;
                    try { block = b.mem_read(sub, (int) SUB); } catch (Throwable e) { continue; }
                    if (isAllZero(block)) continue;
                    a.blocks.put(sub, block);
                    nonzero++;
                }
            }
            System.out.printf("[perfn] Phase1 max 专属资产: heapBase=0x%x entry=0x%x ret=0x%x "
                            + "thr=0x%x blocks=%d%n",
                    a.heapBase, a.entry, a.ret, a.thr, nonzero);
        }

        // ---------- Phase 2：全新 emulator，只铺 max 专属资产 + 同一个 frame ----------
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.perfn.max.replay", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            rt.patchFlags();
            rt.setHeapBaseOverride(a.heapBase);
            Backend backend = faee.backend();
            assertEquals("appBase 必须与资产一致", a.appBase, rt.appBase());
            assertEquals("flutterBase 必须与资产一致", a.flutterBase, rt.flutterBase());

            backend.mem_map(a.heapBase, 0x100000000L, 7);
            int written = 0;
            for (Map.Entry<Long, byte[]> e : a.blocks.entrySet()) {
                long addr = e.getKey();
                byte[] data = e.getValue();
                if ((addr >= 0x13c00000L && addr < 0x100000000L)
                        || (addr >= 0xe0000000L && addr < 0xf0000000L)) {
                    try { backend.mem_map(addr, data.length, 7); } catch (Throwable ignore) { }
                }
                try { backend.mem_write(addr, data); written++; } catch (Throwable ignore) { }
            }
            Q3HeapAssetColdBootTest.patchDlrtSlotsStatic(backend, off, rt.appBase(), rt.flutterBase());
            System.out.printf("[perfn] Phase2 铺回 %d 块，不调 Dart_Initialize%n", written);

            CapturedFrame f = new CapturedFrame();
            System.arraycopy(a.regs, 0, f.regs, 0, 34);
            f.entry = a.entry;
            f.ret = a.ret;
            f.aotInsns = a.aotInsns;

            ReplayResult r = AotDirectEntryExecutor.replay(backend, f, MAX_INSNS);
            long expected = a.heapBase + (10L << 1);
            System.out.printf("[perfn] max 回放: %s expectedX0=0x%x%n", r, expected);
            if (!r.ok() && !r.tail.isEmpty()) {
                System.out.println("[perfn] tail[末5]: " + r.tail.subList(Math.max(0, r.tail.size() - 5), r.tail.size()));
            }

            assertTrue("每函数专属资产回放不得异常/越界: " + r, r.ok());
            assertEquals("必须停在 max 自己的 ret", f.ret, r.endPc);
            assertEquals("max(10,2) 必须返回 Smi(10)", expected, r.endX0);
            System.out.println("[perfn] === PER-FUNCTION ASSET PASS — 每函数 dump 一次即可脱机调用 ===");
        }
    }

    private static boolean isAllZero(byte[] b) {
        for (byte x : b) if (x != 0) return false;
        return true;
    }

    private static void require(String label, Path p) {
        assumeTrue(label + " 不在，跳过", Files.exists(p));
    }
}
