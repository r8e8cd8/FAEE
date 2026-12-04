package com.faee.unidbg.test;

import com.faee.unidbg.dart.decode.DartObjectDecoder;
import com.faee.unidbg.dart.object.DartArray;
import com.faee.unidbg.dart.object.DartClosure;
import com.faee.unidbg.dart.object.DartInstance;
import com.faee.unidbg.dart.object.DartObject;
import com.faee.unidbg.dart.object.DartString;
import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.snapshot.ElfSegmentMapper;
import com.faee.unidbg.snapshot.MemoryRegion;
import com.faee.unidbg.snapshot.SnapshotManifest;
import com.faee.unidbg.snapshot.SnapshotMemoryMapper;
import com.faee.unidbg.snapshot.SnapshotReader;
import com.faee.unidbg.snapshot.SnapshotValidator;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * U3 验收测试：把现有 FAEE 真机 Dump（E25 三张表 + E26 对象图）映射进 Unidbg，
 * 并从模拟内存解码真实 String / Array / Instance / Closure，与真机 dump 的 Python 解析结果逐条一致。
 */
public class SnapshotRestoreTest {

    private static final Path SNAP = Paths.get(System.getProperty("faee.snap.dir", "../unicorn_poc/e26_out"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.libapp", "../analysis/billd/lib/arm64-v8a/libapp.so"));
    private static final Path REFERENCE = Paths.get(System.getProperty(
            "faee.reference", "../unicorn_poc/u3_out/u3_reference.tsv"));
    private static final Path LOGS = Paths.get("logs");

    private FaeeEmulator faee;
    private SnapshotManifest mf;
    private SnapshotMemoryMapper mapper;
    private DartObjectDecoder decoder;
    private Map<Long, Integer> sizes;

    @Before
    public void setUp() throws IOException {
        mf = SnapshotReader.read(SNAP);
        Map<String, Boolean> checks = SnapshotValidator.validate(mf);
        System.out.println("[u3] validator checks: " + checks);
        SnapshotValidator.require(checks);

        faee = new FaeeEmulator("com.faee.unidbg.snapshot");
        mapper = new SnapshotMemoryMapper(faee.backend());
        // 1) libapp.so 按真机 bias 映射 PT_LOAD 段（快照里指向模块的指针保持有效）
        java.util.List<long[]> segs = ElfSegmentMapper.mapLoadSegments(faee.backend(), LIBAPP, mf.biasApp);
        for (long[] seg : segs) {
            mapper.recordExternal("libapp", seg[0], seg[1]);
        }
        System.out.printf("[u3] libapp.so @0x%x, PT_LOAD segments=%d%n", mf.biasApp, segs.size());
        // 2) 快照区域按真机地址映射：并集映射 + E26 写入顺序（PP→dispatch→THR→对象图）
        mapper.restoreSnapshot(mf);
        // 3) 真机现场的栈与停靠页（E25/E26 约定）
        mapper.mapZeroed("stack", (SnapshotReader.STACK & ~0xFFFL) - 0x10000L, SnapshotReader.PARK, SnapshotReader.RW);
        mapper.mapZeroed("park", SnapshotReader.PARK, SnapshotReader.PARK + 0x1000, unicorn.UnicornConst.UC_PROT_ALL);
        System.out.println("[u3] layout:\n" + mapper.layoutReport());

        sizes = new HashMap<>();
        for (SnapshotManifest.ObjectRecord r : mf.objects) {
            sizes.put(r.addr, r.size);
        }
        decoder = new DartObjectDecoder(faee.backend(), mf.heapBase, sizes, DartObjectDecoder.DEFAULT_MAX_DEPTH);
    }

    @After
    public void tearDown() throws Exception {
        if (faee != null) {
            faee.close();
        }
    }

    /** 步骤 8：区域回读一致（重叠段除外）＋每个对象体逐字节一致。 */
    @Test
    public void testMappedBytesMatchSnapshot() throws IOException {
        // 对象图覆盖区间（重叠时后写者生效，先写区域只在未被覆盖处可验）
        Map<Long, Integer> covered = new HashMap<>();
        for (SnapshotManifest.ObjectRecord r : mf.objects) {
            covered.put(r.addr, r.size);
        }
        for (MemoryRegion r : mf.regions) {
            if (r.name.equals("heap")) {
                continue;   // heap 是对象图的铺零视图，重叠语义由对象体校验覆盖
            }
            assertTrue("region " + r.name + " bytes differ (non-overlapped part)",
                    mapper.verifyNonOverlapped(r, covered));
        }
        int mismatches = 0;
        for (SnapshotManifest.ObjectRecord r : mf.objects) {
            if (!java.util.Arrays.equals(faee.backend().mem_read(r.addr, r.size), r.data)) {
                mismatches++;
            }
        }
        assertEquals(0, mismatches);
    }

    /** 步骤 8：PP 槽指针分类——只按 tagged 语义识别，不修改任何内存值。 */
    @Test
    public void testObjectPoolPointerClassification() {
        MemoryRegion pp = SnapshotValidator.region(mf, "pp");
        long heapSpan = mf.maxEnd - mf.heapBase;
        int slots = 0, smi = 0, heapResolved = 0, heapUnresolved = 0, outsideHeap = 0;
        java.nio.ByteBuffer b = java.nio.ByteBuffer.wrap(pp.data).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i + 8 <= pp.size; i += 8) {
            long v = b.getLong(i);
            slots++;
            if ((v & 1) == 0) {
                smi++;
            } else if (com.faee.unidbg.dart.decode.TaggedValueDecoder.isHeapRef(v, mf.heapBase, heapSpan)) {
                if (sizes.containsKey(v & ~1L)) {
                    heapResolved++;
                } else {
                    heapUnresolved++;
                }
            } else {
                outsideHeap++;   // 指向 libapp 模块内（代码/常量）或其他映射
            }
        }
        System.out.printf("[u3] PP slots=%d smi=%d heapResolved=%d heapUnresolved=%d outsideHeap=%d%n",
                slots, smi, heapResolved, heapUnresolved, outsideHeap);
        assertEquals(mf.ppSlots, slots);
        assertEquals(mf.ppSlots, smi + heapResolved + heapUnresolved + outsideHeap);
        assertEquals(15313, heapResolved + heapUnresolved + outsideHeap);   // meta: pp_tagged_slots
        assertTrue("PP 堆引用必须全部解析到对象图", heapResolved > 0 && heapUnresolved == 0);
    }

    private static byte[] byteArr(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    /** 步骤 9：String / Array / Instance / Closure 与真机 dump 的 Python 解析结果逐条一致。 */
    @Test
    public void testDecodeMatchesDeviceReference() throws IOException {
        int n = 0, truncated = 0;
        Map<String, Integer> perType = new LinkedHashMap<>();
        StringBuilder report = new StringBuilder();
        for (String line : Files.readAllLines(REFERENCE, StandardCharsets.UTF_8)) {
            if (line.isEmpty()) {
                continue;
            }
            String[] c = line.split("\t", -1);
            long addr = Long.parseLong(c[1].substring(2), 16);
            int cid = Integer.parseInt(c[2]);
            DartObject o = decoder.decodeAt(addr);
            assertTrue("decode failed @" + c[1] + ": " + o.reason, o.valid);
            assertEquals("cid mismatch @" + c[1], cid, o.cid);
            perType.merge(c[0], 1, Integer::sum);
            switch (c[0]) {
                case "S":
                    DartString s = (DartString) o;
                    assertEquals("len mismatch @" + c[1], Integer.parseInt(c[3]), s.length);
                    assertEquals("text mismatch @" + c[1],
                            new String(byteArr(c[4]), StandardCharsets.UTF_8), s.text);
                    break;
                case "A":
                    DartArray a = (DartArray) o;
                    int refLength = Integer.parseInt(c[3]);
                    if (a.truncated) {
                        // E26 fallback 窗口对象：dump 不完整（size_tag=0），真实 length 超出
                        // 已 dump 容量。解码器诚实截断并标记 truncated，长度对照取容量上限。
                        truncated++;
                        assertEquals("truncated length mismatch @" + c[1],
                                Math.min(refLength, (o.size - 16) / 4), a.length);
                    } else {
                        assertEquals("length mismatch @" + c[1], refLength, a.length);
                    }
                    break;
                case "C":
                    assertTrue(o instanceof DartClosure);
                    assertEquals("size mismatch @" + c[1], Integer.parseInt(c[3]), o.size);
                    break;
                default:
                    assertTrue(o instanceof DartInstance);
                    assertEquals("size mismatch @" + c[1], Integer.parseInt(c[3]), o.size);
            }
            if (n < 3 || (c[0].equals("C") && perType.get("C") <= 2)) {
                report.append(c[0]).append(' ').append(o.toJson()).append('\n');
            }
            n++;
        }
        assertEquals(5802, n);
        assertEquals(6, truncated);   // E26 meta: fallback_window=6，对象图本身不完整
        assertEquals(Integer.valueOf(3534), perType.get("S"));
        assertEquals(Integer.valueOf(400), perType.get("A"));
        assertEquals(Integer.valueOf(98), perType.get("C"));
        assertEquals(Integer.valueOf(1770), perType.get("I"));
        System.out.println("[u3] decoded vs reference: " + perType + " truncatedArrays=" + truncated);
        System.out.println("[u3] samples:\n" + report);
        Files.createDirectories(LOGS);
        Files.write(LOGS.resolve("u3_decode_samples.jsonl"), report.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** 步骤 9：非法对象检测——不在对象图内 / 未对齐的指针必须被拒绝，而不是读出垃圾。 */
    @Test
    public void testInvalidObjectDetection() {
        assertFalse(decoder.decodeAt(0x7a00000008L).valid);           // 在 heap 跨度内但未 dump
        assertFalse(decoder.decodeAt(0x7a00008081L).valid);           // 未 8 字节对齐
        assertFalse(decoder.decodeAt(mf.heapBase - 0x1000L).valid);   // heap 之外
        SnapshotManifest.ObjectRecord nullRec = null;
        for (SnapshotManifest.ObjectRecord r : mf.objects) {
            if (r.cid == 171) {
                nullRec = r;
            }
        }
        assertNotNull(nullRec);
        DartObject nil = decoder.decodeAt(nullRec.addr);
        assertTrue(nil.valid && nil.isNull());
        assertEquals(DartObject.smi(42).smi, 42L);
    }
}
