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

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * 第②步：live-heap 镜像资产化。
 *
 * dumpAsset()        —— 活 VM 初始化一次，把整份 live heap + AOT 现场序列化成磁盘资产。
 * replayFromAsset()  —— 全新 emulator 只读资产文件，全程不调 Dart_Initialize，
 *                       直接回放并对齐真机 truth；可单独运行以证明脱机。
 *
 * 通过标准（不包装）：
 *   - 回放 0 fault、停在录制 ret；
 *   - 解码返回对象的 category/breaking/text/scopes 四字段与真机 truth 逐组一致；
 *   - replayFromAsset 单独运行时不触碰任何活 VM 初始化。
 */
public class Q3HeapAssetColdBootTest {

    static final Path VM_JSON = Q3StringParamConstructTest.VM_JSON;
    static final Path FLUTTER = Q3StringParamConstructTest.FLUTTER;
    static final Path LIBAPP = Q3StringParamConstructTest.LIBAPP;
    private static final Path TRUTH = Paths.get("../flutter-aot-inspector/e2e_validation_report.json");
    private static final Path ASSET = Paths.get("target/faee-assets/localsend-parseEntry.heap.bin");

    private static final long MAX_INSNS = 2_000_000L;
    private static final long HEAP_LO = 0x0L, HEAP_HI = 0x200000000L;
    private static final long CHUNK = 0x100000L, SUB = 0x10000L;
    private static final byte[] MAGIC = "FAEEHAP1".getBytes(StandardCharsets.US_ASCII);
    private static final int VERSION = 1;

    private static void require(String label, Path p) {
        assumeTrue(label + " 不在，跳过", Files.exists(p));
    }

    /** 可序列化的资产：现场元数据 + 全部非零内存块。 */
    static final class Asset {
        long heapBase, appBase, flutterBase, thr, dataAddr, baselineLen;
        long entry, ret, aotInsns;
        String appSha, flutterSha;   // 资产生成时的 SO 指纹，防止拿错 SO 假装通过
        final long[] regs = new long[34];
        final Map<Long, byte[]> blocks = new LinkedHashMap<>();
    }

    // ---------------- 序列化 ----------------

    private static void writeAsset(Path p, Asset a) throws Exception {
        Files.createDirectories(p.getParent());
        try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(p)))) {
            out.write(MAGIC);
            out.writeInt(VERSION);
            out.writeLong(a.heapBase);
            out.writeLong(a.appBase);
            out.writeLong(a.flutterBase);
            out.writeLong(a.thr);
            out.writeLong(a.dataAddr);
            out.writeLong(a.baselineLen);
            out.writeLong(a.entry);
            out.writeLong(a.ret);
            out.writeLong(a.aotInsns);
            out.writeUTF(a.appSha == null ? "" : a.appSha);
            out.writeUTF(a.flutterSha == null ? "" : a.flutterSha);
            for (long r : a.regs) out.writeLong(r);
            out.writeInt(a.blocks.size());
            for (Map.Entry<Long, byte[]> e : a.blocks.entrySet()) {
                out.writeLong(e.getKey());
                out.writeInt(e.getValue().length);
                out.write(e.getValue());
            }
        }
    }

    static Asset readAsset(Path p) throws Exception {
        Asset a = new Asset();
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(p)))) {
            byte[] magic = new byte[MAGIC.length];
            in.readFully(magic);
            assertArrayEquals("资产 magic 不符", MAGIC, magic);
            assertEquals("资产版本不符", VERSION, in.readInt());
            a.heapBase = in.readLong();
            a.appBase = in.readLong();
            a.flutterBase = in.readLong();
            a.thr = in.readLong();
            a.dataAddr = in.readLong();
            a.baselineLen = in.readLong();
            a.entry = in.readLong();
            a.ret = in.readLong();
            a.aotInsns = in.readLong();
            a.appSha = in.readUTF();
            a.flutterSha = in.readUTF();
            for (int i = 0; i < 34; i++) a.regs[i] = in.readLong();
            int n = in.readInt();
            for (int i = 0; i < n; i++) {
                long addr = in.readLong();
                int len = in.readInt();
                byte[] b = new byte[len];
                in.readFully(b);
                a.blocks.put(addr, b);
            }
        }
        return a;
    }

    private static CapturedFrame frameOf(Asset a) {
        CapturedFrame f = new CapturedFrame();
        System.arraycopy(a.regs, 0, f.regs, 0, 34);
        f.entry = a.entry;
        f.ret = a.ret;
        f.aotInsns = a.aotInsns;
        return f;
    }

    // ---------------- Phase 1：生成资产 ----------------

    @Test
    public void dumpAsset() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        require("truth", TRUTH);
        VmOffsets off = VmOffsets.load(VM_JSON);

        Map<String, Object> report = Json.parseObject(Files.readString(TRUTH));
        List<?> results = (List<?>) report.get("results");
        String baseline = longestInput(results);
        assertNotNull("truth 非空", baseline);

        Asset a = new Asset();
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.asset.dump", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);

            Backend backend = faee.backend();
            a.heapBase = faee.largeMmapHandler().lastAddr() & 0xFFFFFFFF00000000L;
            a.appBase = rt.appBase();
            a.flutterBase = rt.flutterBase();
            long codeStart = a.appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = a.appBase + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();

            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            final String baselineFinal = baseline;
            CapturedFrame frame = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> res[0] = rt.invokeClosureWithArgs("_parseEntry", baselineFinal));
            assertTrue("必须录到 AOT 现场", frame.valid());
            assertNull("基线调用不能报错", res[0] == null ? "null" : res[0].error);

            a.entry = frame.entry;
            a.ret = frame.ret;
            a.aotInsns = frame.aotInsns;
            a.appSha = sha256(LIBAPP);
            a.flutterSha = sha256(FLUTTER);
            System.arraycopy(frame.regs, 0, a.regs, 0, 34);
            a.thr = frame.regs[3];
            a.baselineLen = baseline.length();
            a.dataAddr = findBytes(backend, a.heapBase, baseline.getBytes(StandardCharsets.UTF_8));
            assertTrue("必须找到 String data", a.dataAddr > 0);

            // 两级扫描：1MB 探测可读性 → 64KB 细分读（稀疏映射区必须细分）
            int nonzero = 0;
            for (long addr = HEAP_LO; addr < HEAP_HI; addr += CHUNK) {
                try {
                    backend.mem_read(addr, 8);
                } catch (Throwable e) {
                    continue;
                }
                for (long sub = addr; sub < addr + CHUNK; sub += SUB) {
                    byte[] block;
                    try {
                        block = backend.mem_read(sub, (int) SUB);
                    } catch (Throwable e) {
                        continue;
                    }
                    if (isAllZero(block)) continue;
                    a.blocks.put(sub, block);
                    nonzero++;
                }
            }
            System.out.printf("[asset] dump: heapBase=0x%x app=0x%x flt=0x%x thr=0x%x data=0x%x "
                            + "entry=0x%x ret=0x%x baselineLen=%d blocks=%d%n",
                    a.heapBase, a.appBase, a.flutterBase, a.thr, a.dataAddr,
                    a.entry, a.ret, a.baselineLen, nonzero);
        }
        writeAsset(ASSET, a);
        System.out.printf("[asset] 资产已写入 %s (%d KB, %d 块)%n",
                ASSET, Files.size(ASSET) / 1024, a.blocks.size());
    }

    // ---------------- Phase 2：只读资产回放（脱机） ----------------

    @Test
    public void replayFromAsset() throws Exception {
        require("vm.json", VM_JSON);
        require("libflutter.so", FLUTTER);
        require("libapp.so", LIBAPP);
        require("truth", TRUTH);
        if (!Files.exists(ASSET)) dumpAsset(); // 全量套件里顺序不定，缺资产则先生成
        assumeTrue("资产必须存在", Files.exists(ASSET));

        Asset a = readAsset(ASSET);
        // 来源绑定：资产必须来自当前这两份 SO，否则绝对地址/对象布局全部失效
        assertEquals("资产 libapp.so 指纹与当前 SO 不符", a.appSha, sha256(LIBAPP));
        assertEquals("资产 libflutter.so 指纹与当前 SO 不符", a.flutterSha, sha256(FLUTTER));
        CapturedFrame frame = frameOf(a);
        VmOffsets off = VmOffsets.load(VM_JSON);
        Map<String, Object> report = Json.parseObject(Files.readString(TRUTH));
        List<?> results = (List<?>) report.get("results");

        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.asset.replay", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            rt.patchFlags();
            rt.setHeapBaseOverride(a.heapBase); // 脱机：静态喂 heapBase
            Backend backend = faee.backend();

            // 断言 base 与资产一致（否则资产里的绝对地址全部失效）
            assertEquals("appBase 必须与资产一致", a.appBase, rt.appBase());
            assertEquals("flutterBase 必须与资产一致", a.flutterBase, rt.flutterBase());

            // mmap 8GiB compressed heap + 铺回资产
            backend.mem_map(a.heapBase, 0x100000000L, 7);
            int written = 0, mapped = 0, skipped = 0;
            for (Map.Entry<Long, byte[]> e : a.blocks.entrySet()) {
                long addr = e.getKey();
                byte[] data = e.getValue();
                if ((addr >= 0x13c00000L && addr < 0x100000000L)
                        || (addr >= 0xe0000000L && addr < 0xf0000000L)) {
                    try { backend.mem_map(addr, data.length, 7); mapped++; } catch (Throwable ignore) { }
                }
                try {
                    backend.mem_write(addr, data);
                    written++;
                } catch (Throwable we) {
                    skipped++;
                }
            }
            patchDlrtSlotsStatic(backend, off, rt.appBase(), rt.flutterBase());
            System.out.printf("[asset] 铺回 %d 块（新映射 %d / 跳过 %d）%n", written, mapped, skipped);

            // 逐组 truth：只改 String data + length，回放，四字段逐字段对齐
            int passed = 0;
            for (Object ro : results) {
                Map<?, ?> row = (Map<?, ?>) ro;
                String input = (String) row.get("entry");
                Map<?, ?> exp = (Map<?, ?>) row.get("expected");
                assertTrue("目标不能长于基线: " + input, input.length() <= a.baselineLen);
                backend.mem_write(a.dataAddr, input.getBytes(StandardCharsets.UTF_8));
                backend.mem_write(a.dataAddr - 8, u64((long) input.length() << 1));

                ReplayResult r = AotDirectEntryExecutor.replay(backend, frame, MAX_INSNS);
                assertTrue("回放不得异常/越界 " + input + ": " + r, r.ok());
                assertEquals("必须停在 ret " + input, frame.ret, r.endPc);

                DartVmRuntime.ChangelogFields f = rt.decodeChangelogEntryAt(r.endX0);
                boolean ok = fieldsMatch(f, exp);
                if (ok) passed++;
                System.out.printf("[asset] %-32s insns=%d cat=%d/%d text=%s/%s pass=%s%n",
                        input, r.insns, f.categoryValue, ((Number) exp.get("category")).intValue(),
                        f.text, exp.get("text"), ok);
            }
            System.out.printf("[asset] === DISK-ASSET COLD BOOT %d/%d — 0 次 Dart_Initialize ===%n",
                    passed, results.size());
            assertEquals("磁盘资产回放必须全部对齐真机 truth", results.size(), passed);
        }
    }

    // ---------------- 工具 ----------------

    private static boolean fieldsMatch(DartVmRuntime.ChangelogFields f, Map<?, ?> exp) {
        int expCat = ((Number) exp.get("category")).intValue();
        int expBreak = ((Number) exp.get("breaking")).intValue();
        String expText = (String) exp.get("text");
        List<?> expScopes = (List<?>) exp.get("scopes");
        return f.categoryValue == expCat && f.breakingValue == expBreak
                && expText.equals(f.text) && f.scopesLength == expScopes.size()
                && expScopes.equals(f.scopesItems);
    }

    private static String longestInput(List<?> results) {
        String best = null;
        for (Object ro : results) {
            String s = (String) ((Map<?, ?>) ro).get("entry");
            if (best == null || s.length() > best.length()) best = s;
        }
        return best;
    }

    static void patchDlrtSlotsStatic(Backend backend, VmOffsets off, long appBase, long flutterBase) {
        long[] slots = off.dlrtSlots();
        String[] tags = {"_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions"};
        for (String tag : tags) {
            long img = appBase + off.snapshot(tag);
            long sec = img + 0x40;
            long bss = img + read8(backend, sec + 0x10);
            for (long slot : slots) {
                write8(backend, bss, flutterBase + slot);
                bss += 8;
            }
        }
    }

    private static boolean isAllZero(byte[] b) {
        for (byte x : b) if (x != 0) return false;
        return true;
    }

    private static long findBytes(Backend backend, long heapBase, byte[] needle) {
        long chunk = 0x100000;
        for (long addr = heapBase; addr < heapBase + 0x2000000; addr += chunk) {
            byte[] mem;
            try { mem = backend.mem_read(addr, (int) chunk); } catch (Throwable t) { continue; }
            outer:
            for (int i = 0; i + needle.length <= mem.length; i++) {
                for (int j = 0; j < needle.length; j++) {
                    if (mem[i + j] != needle[j]) continue outer;
                }
                return addr + i;
            }
        }
        return -1;
    }

    private static String sha256(Path p) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p));
        StringBuilder sb = new StringBuilder();
        for (byte x : digest) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    private static long read8(Backend b, long addr) {
        return ByteBuffer.wrap(b.mem_read(addr, 8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static byte[] u64(long v) {
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array();
    }

    private static void write8(Backend b, long addr, long v) {
        b.mem_write(addr, u64(v));
    }
}
