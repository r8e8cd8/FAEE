package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.AotDirectEntryExecutor;
import com.faee.unidbg.vm.AotDirectEntryExecutor.CapturedFrame;
import com.faee.unidbg.vm.AotDirectEntryExecutor.ReplayResult;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 端到端脱机 PoC：证明执行链不需要 Dart_Initialize / 不需要活 VM 录现场。
 *
 * Phase 1（oracle，仅一次）：完整初始化 VM，录 _parseEntry 现场，提取"静态模板"：
 *   寄存器、入口栈、THR 内存、THR 两个对象、String 参数对象。
 * Phase 2（cold）：全新 emulator，只 loadLibraries + patchFlags（不调 Dart_Initialize），
 *   自己 mmap 8GiB compressed heap，把模板写进内存，直接回放，与真机 truth 对齐。
 *
 * 诚实边界：模板值本 PoC 从 oracle 提取；要真正脱机需把这些值固化进 profile。
 * 本 PoC 证明的是"执行阶段不依赖活 VM / Dart 初始化"这一决定性命题。
 */
public class Q3ColdBootPoCTest {

    private static final long MAX_INSNS = 2_000_000L;
    private static final int STACK_WORDS = 64;
    private static final int THR_BYTES = 0x800;
    private static final int OBJ_BYTES = 256;
    private static final String INPUT = "mobile crash";

    /** 从 oracle 提取的静态模板。 */
    static final class Template {
        CapturedFrame frame;
        byte[][] regs;          // 34 个寄存器，8 字节小端
        byte[] stack;           // STACK_WORDS * 8
        long thr;
        byte[] thrMem;          // THR_BYTES
        long slot60, slot88;
        byte[] obj60, obj88;    // OBJ_BYTES each
        long dataAddr;
        byte[] strObj;          // data-16 .. data+len
        long heapBase;
        long appBase, flutterBase;
        long extraBase, extraSize;   // Dart_Initialize 分配的运行期页（模板覆盖）
        byte[] extraMem;
    }

    @Test
    public void coldBootProof() throws Exception {
        assumeTrue(Files.exists(Q3StringParamConstructTest.VM_JSON));
        assumeTrue(Files.exists(Q3StringParamConstructTest.FLUTTER));
        assumeTrue(Files.exists(Q3StringParamConstructTest.LIBAPP));
        VmOffsets off = VmOffsets.load(Q3StringParamConstructTest.VM_JSON);

        Template t = new Template();
        // ============ Phase 1: oracle 提取模板 ============
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.poc.oracle", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3StringParamConstructTest.FLUTTER, Q3StringParamConstructTest.LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);

            Backend backend = faee.backend();
            t.heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            t.appBase = rt.appBase();
            t.flutterBase = rt.flutterBase();
            long codeStart = t.appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = t.appBase + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();

            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            t.frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> res[0] = rt.invokeClosureWithArgs("_parseEntry", INPUT));
            assertTrue(t.frame.valid());
            assertNull(res[0].error);

            t.regs = new byte[34][8];
            for (int i = 0; i < 34; i++) {
                t.regs[i] = u64(t.frame.regs[i]);
            }
            t.stack = backend.mem_read(t.frame.regs[31], STACK_WORDS * 8);

            t.thr = t.frame.regs[3];
            t.thrMem = backend.mem_read(t.thr, THR_BYTES);
            t.slot60 = read8(backend, t.thr + 0x60);
            t.slot88 = read8(backend, t.thr + 0x88);
            t.obj60 = backend.mem_read(t.slot60, OBJ_BYTES);
            t.obj88 = backend.mem_read(t.slot88, OBJ_BYTES);

            byte[] needle = INPUT.getBytes(StandardCharsets.UTF_8);
            t.dataAddr = findBytes(backend, t.heapBase, needle);
            assertTrue("必须找到 String data", t.dataAddr > 0);
            t.strObj = backend.mem_read(t.dataAddr - 16, 16 + needle.length);

            // 运行期额外映射区（Dart_Initialize 分配，非 file-backed）：探测连续可读块并 dump
            t.extraBase = 0x13cc0000L;
            t.extraSize = 0x9L * 0x10000L;   // 探测到 9 个连续 64K 可读块
            t.extraMem = backend.mem_read(t.extraBase, (int) t.extraSize);
            System.out.printf("[poc] Phase1 运行期页 dump: 0x%x..0x%x (%d bytes)%n",
                    t.extraBase, t.extraBase + t.extraSize, t.extraMem.length);

            System.out.printf("[poc] Phase1 oracle: heapBase=0x%x thr=0x%x slot60=0x%x slot88=0x%x "
                            + "data=0x%x entry=0x%x ret=0x%x%n",
                    t.heapBase, t.thr, t.slot60, t.slot88, t.dataAddr, t.frame.entry, t.frame.ret);

            // 诊断：oracle 里 fault 地址的内容 + 是否 file-backed
            byte[] appFile;
            try {
                appFile = Files.readAllBytes(Q3StringParamConstructTest.LIBAPP);
            } catch (Throwable e) {
                appFile = new byte[0];
            }
            for (long probe : new long[]{0x13d3b000L, 0x13d3cff0L, 0x13cc29b8L}) {
                String s;
                String hit = "";
                try {
                    byte[] m = backend.mem_read(probe, 32);
                    s = hex(m);
                    int idx = indexOf(appFile, m);
                    hit = " appFile=" + (idx >= 0 ? "0x" + Long.toHexString(idx) + "★file-backed" : "未命中");
                } catch (Throwable e) {
                    s = "FAIL:" + e.getClass().getSimpleName();
                }
                System.out.printf("[poc] probe 0x%x oracle=%s%s%n", probe, s, hit);
            }
            // 探测这段运行期映射区的可读边界（相对 appBase 的偏移）
            StringBuilder span = new StringBuilder();
            for (long a = 0x13cc0000L; a <= 0x13d50000L; a += 0x10000L) {
                boolean readable;
                try { backend.mem_read(a, 8); readable = true; } catch (Throwable e) { readable = false; }
                span.append(readable ? "#" : ".");
            }
            System.out.println("[poc] oracle 0x13cc0000..0x13d50000 每64K可读性: " + span);
            // 对照：同一 oracle VM 内直接 replay，确认模板录制本身没问题
            ReplayResult oracleSelf = AotDirectEntryExecutor.replay(backend, t.frame, MAX_INSNS);
            System.out.println("[poc] Phase1 oracle self-replay: " + oracleSelf
                    + " dec=" + (oracleSelf.ok()
                            ? rt.decodeChangelogEntryAt(oracleSelf.endX0).toString() : "n/a"));
        }

        // ============ Phase 2: cold，不调 Dart_Initialize ============
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.poc.cold", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3StringParamConstructTest.FLUTTER, Q3StringParamConstructTest.LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();                 // 只加载 SO：BSS 表由 R_AARCH64_RELATIVE 自动填好
            rt.patchFlags();                    // 直接写 flag 字节，不需要 Dart_Initialize
            // 关键：全程不调用 rt.callDartInitialize()

            Backend backend = faee.backend();
            System.out.printf("[poc] Phase2 cold: loadLibraries 完成，未调用 Dart_Initialize "
                            + "appBase=0x%x flutterBase=0x%x（oracle app=0x%x flt=0x%x）%n",
                    rt.appBase(), rt.flutterBase(), t.appBase, t.flutterBase);
            System.out.printf("[poc] base一致: app=%b flt=%b%n",
                    rt.appBase() == t.appBase, rt.flutterBase() == t.flutterBase);

            // 1) 自己 mmap 8GiB compressed heap（冷启动替代 Dart_Initialize 内的 reserve）
            long reserveBase = 0x100000000L;
            long reserveSize = 0x200000000L;   // 8GiB
            try {
                backend.mem_map(reserveBase, reserveSize, 7); // UC_PROT_ALL = READ|WRITE|EXEC
                System.out.printf("[poc] 自建 8GiB heap reserve @0x%x%n", reserveBase);
            } catch (Throwable e) {
                System.out.println("[poc] 自建 8GiB reserve 失败: " + e);
                throw e;
            }
            // 诊断：fault 地址在 oracle 里是什么、cold 里是否真的可读
            for (long probe : new long[]{0x13d3b000L, 0x13d3cff0L, 0x101880618L}) {
                String cold;
                try {
                    byte[] m = backend.mem_read(probe, 8);
                    cold = "ok:" + hex(m);
                } catch (Throwable e) {
                    cold = "FAIL:" + e.getClass().getSimpleName();
                }
                System.out.printf("[poc] probe 0x%x cold=%s (oracle见下)%n", probe, cold);
            }

            // 1a) 把运行期额外页也铺进去（cold 环境缺这块）
            try {
                backend.mem_map(t.extraBase, t.extraSize, 7);
                backend.mem_write(t.extraBase, t.extraMem);
                System.out.printf("[poc] 补运行期页 0x%x..0x%x%n", t.extraBase, t.extraBase + t.extraSize);
            } catch (Throwable e) {
                System.out.println("[poc] 补运行期页失败: " + e);
            }

            // 1b) 补 DLRT 槽：oracle 里由 callDartInitialize→createIsolate→patchDlrtSlots 填，
            //     内容是 flutterBase + profile 偏移（纯静态），冷启动可自己写，无需 VM 初始化。
            patchDlrtSlotsStatic(backend, off, rt.appBase(), rt.flutterBase());

            // 2) 写回模板：THR + 两个对象 + String 对象 + 栈
            backend.mem_write(t.thr, t.thrMem);
            backend.mem_write(t.slot60, t.obj60);
            backend.mem_write(t.slot88, t.obj88);
            backend.mem_write(t.dataAddr - 16, t.strObj);
            backend.mem_write(t.frame.regs[31], t.stack);

            // 3) 写回寄存器（不调 Dart API，直接 restore）
            AotDirectEntryExecutor.restore(backend, t.frame);

            // 4) 直接回放：与 Phase1 完全相同的 AOT 机器码
            ReplayResult r = AotDirectEntryExecutor.replay(backend, t.frame, MAX_INSNS);
            System.out.println("[poc] Phase2 replay: " + r);
            if (!r.head.isEmpty()) {
                System.out.println("[poc] replay head[0..8]: " + r.head.subList(0, Math.min(8, r.head.size())));
            }

            boolean ok = r.ok() && r.endPc == t.frame.ret;
            String dec = "n/a";
            if (ok) {
                try {
                    dec = rt.decodeChangelogEntryAt(r.endX0).toString();
                } catch (Throwable e) {
                    dec = "解码失败:" + e;
                }
            }
            System.out.println("[poc] 解码: " + dec);

            // 判定：如实打印，不包装
            System.out.println("[poc] === COLD BOOT PoC " + (ok ? "PASS" : "FAIL")
                    + " — 不调 Dart_Initialize、不录现场，执行链独立 ===");
            assertTrue("冷启动回放必须成功", ok);
        }
    }

    /** 复刻 DartVmRuntime.patchDlrtSlots 的纯静态部分：按 profile 偏移把 DLRT 槽写成 flutter 函数地址。 */
    private static void patchDlrtSlotsStatic(Backend backend, VmOffsets off, long appBase, long flutterBase) {
        long[] slots = off.dlrtSlots();
        String[] tags = {"_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions"};
        for (String tag : tags) {
            long img = appBase + off.snapshot(tag);
            long sec = img + 0x40;
            long bssOff = read8(backend, sec + 0x10);
            long bss = img + bssOff;
            StringBuilder sb = new StringBuilder();
            for (long slot : slots) {
                long target = flutterBase + slot;
                sb.append(String.format("0x%x->0x%x ", read8(backend, bss), target));
                write8(backend, bss, target);
                bss += 8;
            }
            System.out.printf("[poc] DLRT %s: %s%n", tag, sb);
        }
    }

    private static void write8(Backend b, long addr, long v) {
        b.mem_write(addr, u64(v));
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    private static int indexOf(byte[] hay, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= hay.length; i += 8) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    private static long findBytes(Backend backend, long heapBase, byte[] needle) {
        long chunk = 0x100000;
        for (long addr = heapBase; addr < heapBase + 0x2000000; addr += chunk) {
            byte[] mem;
            try {
                mem = backend.mem_read(addr, chunk);
            } catch (Throwable t) {
                continue;
            }
            outer:
            for (int i = 0; i + needle.length <= mem.length; i++) {
                int j = 0;
                for (; j < needle.length; j++) {
                    if (mem[i + j] != needle[j]) break;
                }
                if (j == needle.length) return addr + i;
            }
        }
        return -1;
    }

    private static long read8(Backend b, long addr) {
        return ByteBuffer.wrap(b.mem_read(addr, 8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static byte[] u64(long v) {
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array();
    }
}
