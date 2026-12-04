package com.faee.unidbg.snapshot;

import unicorn.UnicornConst;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 读取现有 FAEE Dump（E25 三张表 + E26 对象图），生成 SnapshotManifest。
 * 只读：不修改、不重写任何 dump 文件。
 */
public final class SnapshotReader {

    public static final int REC_SIZE = 40;   // <QIIIIQQ
    public static final int PP_SIZE = 0x20000;
    public static final int DISPATCH_SIZE = 0x20000;
    public static final int THR_SIZE = 0x200;
    public static final long PARK = 0x10020000L;
    public static final long STACK = 0x10003000L;
    public static final int RW = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE;

    private SnapshotReader() {
    }

    /** 解析 key=value（值为十进制或 0x 十六进制）的 meta 文件。 */
    public static Map<String, String> readMeta(Path file) throws IOException {
        Map<String, String> out = new LinkedHashMap<>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#") || !line.contains("=")) {
                continue;
            }
            int i = line.indexOf('=');
            out.put(line.substring(0, i), line.substring(i + 1));
        }
        return out;
    }

    private static long hex(Map<String, String> m, String k) throws IOException {
        String v = m.get(k);
        if (v == null || !v.startsWith("0x")) {
            throw new IOException("meta 缺少十六进制字段 " + k);
        }
        return Long.parseUnsignedLong(v.substring(2), 16);
    }

    private static long num(Map<String, String> m, String k) throws IOException {
        String v = m.get(k);
        if (v == null) {
            throw new IOException("meta 缺少字段 " + k);
        }
        return v.startsWith("0x") ? Long.parseUnsignedLong(v.substring(2), 16) : Long.parseLong(v);
    }

    public static SnapshotManifest read(Path snapDir) throws IOException {
        Map<String, String> m25 = readMeta(snapDir.resolve("e25_meta.txt"));
        Map<String, String> m26 = readMeta(snapDir.resolve("e26_meta.txt"));
        if (!"e25.snapshot/v1".equals(m25.get("schema"))) {
            throw new IOException("unexpected e25 schema: " + m25.get("schema"));
        }
        if (!"e26.objectgraph/v1".equals(m26.get("schema"))) {
            throw new IOException("unexpected e26 schema: " + m26.get("schema"));
        }
        SnapshotManifest mf = new SnapshotManifest();
        mf.schemaE25 = m25.get("schema");
        mf.schemaE26 = m26.get("schema");
        mf.biasApp = hex(m25, "bias_app");
        mf.biasFlutter = hex(m25, "bias_flutter");
        mf.heapBase = hex(m25, "heap_base");
        mf.closure = hex(m25, "closure");
        mf.entryVaddr = hex(m25, "entry_vaddr");
        mf.ppBase = hex(m25, "x27_untag");
        mf.dispatchBase = hex(m25, "x21_untag");
        mf.thrBase = hex(m25, "x26_untag");
        mf.stackBase = hex(m25, "x15_sp");
        mf.biasAppE26 = hex(m26, "bias_app");
        mf.heapBaseE26 = hex(m26, "heap_base");
        mf.ppBaseE26 = hex(m26, "pp_base");
        mf.thrBaseE26 = hex(m26, "thr_base");
        mf.ppSlots = (int) num(m26, "pp_slots");
        mf.objectsDumped = (int) num(m26, "objects_dumped");
        mf.bytesTotal = (int) num(m26, "bytes_total");
        mf.maxEnd = hex(m26, "max_end");

        if ((int) num(m25, "len_pp") != PP_SIZE || (int) num(m25, "len_dispatch") != DISPATCH_SIZE
                || (int) num(m25, "len_thr") != THR_SIZE) {
            throw new IOException("e25 段长度与已知格式不符");
        }
        mf.regions.add(new MemoryRegion("pp", mf.ppBase, RW,
                Files.readAllBytes(snapDir.resolve("e25_pp.bin"))));
        mf.regions.add(new MemoryRegion("dispatch", mf.dispatchBase, RW,
                Files.readAllBytes(snapDir.resolve("e25_dispatch.bin"))));
        mf.regions.add(new MemoryRegion("thr", mf.thrBase, RW,
                Files.readAllBytes(snapDir.resolve("e25_thr.bin"))));

        readObjects(Files.readAllBytes(snapDir.resolve("e26_objects.bin")), mf);
        return mf;
    }

    /** 解析对象图；heap 区域按真机地址铺到 [heapBase, maxEnd)，未 dump 的空洞保持为 0。 */
    static void readObjects(byte[] data, SnapshotManifest mf) throws IOException {
        ByteBuffer b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int off = 0;
        while (off + REC_SIZE <= data.length) {
            b.position(off);
            long addr = b.getLong();
            int cid = b.getInt();
            int sizeTag = b.getInt();
            int size = b.getInt();
            int flags = b.getInt();
            long storedOff = b.getLong();
            b.getLong();   // reserved
            int bodyOff = off + REC_SIZE;
            if (size < 0 || bodyOff + size > data.length) {
                throw new IOException("对象体截断 addr=0x" + Long.toHexString(addr));
            }
            byte[] body = new byte[size];
            System.arraycopy(data, bodyOff, body, 0, size);
            mf.objects.add(new SnapshotManifest.ObjectRecord(
                    addr, cid, sizeTag, size, flags, storedOff, off, body));
            off = bodyOff + size;
        }
        if (off != data.length) {
            throw new IOException("e26_objects.bin 尾部残留字节 " + (data.length - off));
        }
        if (mf.maxEnd <= mf.heapBase || mf.maxEnd - mf.heapBase > Integer.MAX_VALUE) {
            throw new IOException("heap 跨度非法 0x" + Long.toHexString(mf.maxEnd - mf.heapBase));
        }
        byte[] heap = new byte[(int) (mf.maxEnd - mf.heapBase)];
        for (SnapshotManifest.ObjectRecord r : mf.objects) {
            int o = (int) (r.addr - mf.heapBase);
            if (o < 0 || o + r.size > heap.length) {
                throw new IOException("对象超出 heap 跨度 addr=0x" + Long.toHexString(r.addr));
            }
            System.arraycopy(r.data, 0, heap, o, r.size);
        }
        mf.regions.add(new MemoryRegion("heap", mf.heapBase, RW, heap));
    }

    /** 对象地址 -> 记录 索引，供解码器判断“对象是否在已 dump 的对象图内”。 */
    public static Map<Long, SnapshotManifest.ObjectRecord> index(SnapshotManifest mf) {
        Map<Long, SnapshotManifest.ObjectRecord> idx = new HashMap<>();
        for (SnapshotManifest.ObjectRecord r : mf.objects) {
            idx.put(r.addr, r);
        }
        return idx;
    }
}
