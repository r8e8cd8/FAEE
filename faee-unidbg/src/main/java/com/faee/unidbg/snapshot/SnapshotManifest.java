package com.faee.unidbg.snapshot;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/** 统一元数据：解析自 e25.snapshot/v1 + e26.objectgraph/v1，附加每个区域的 SHA-256 校验值。 */
public final class SnapshotManifest {
    public String schemaE25;
    public String schemaE26;
    public long biasApp;
    public long biasFlutter;
    public long heapBase;
    public long closure;
    public long entryVaddr;
    public long ppBase;         // x27_untag
    public long dispatchBase;   // x21_untag
    public long thrBase;        // x26_untag
    public long stackBase;      // x15_sp
    public int ppSlots;
    public int objectsDumped;
    public int bytesTotal;
    public long maxEnd;
    // e26_meta 的独立副本，用于与 e25 交叉校验
    public long biasAppE26;
    public long heapBaseE26;
    public long ppBaseE26;
    public long thrBaseE26;

    public final List<MemoryRegion> regions = new ArrayList<>();
    public final List<ObjectRecord> objects = new ArrayList<>();

    /** e26_objects.bin 的一条记录：40B 定长头 + 对象体。 */
    public static final class ObjectRecord {
        public final long addr;
        public final int cid;
        public final int sizeTag;
        public final int size;
        public final int flags;
        public final long storedOff;
        public final long headerOff;
        public final byte[] data;

        ObjectRecord(long addr, int cid, int sizeTag, int size, int flags,
                     long storedOff, long headerOff, byte[] data) {
            this.addr = addr; this.cid = cid; this.sizeTag = sizeTag; this.size = size;
            this.flags = flags; this.storedOff = storedOff; this.headerOff = headerOff;
            this.data = data;
        }
    }

    public static String sha256(byte[] data) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** 导出 JSON：元信息 + 区域清单（地址区间、权限、SHA-256）。 */
    public String toJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n  \"schema\": [\"").append(schemaE25).append("\", \"").append(schemaE26).append("\"],\n");
        sb.append("  \"bias_app\": \"0x").append(Long.toHexString(biasApp)).append("\",\n");
        sb.append("  \"bias_flutter\": \"0x").append(Long.toHexString(biasFlutter)).append("\",\n");
        sb.append("  \"heap_base\": \"0x").append(Long.toHexString(heapBase)).append("\",\n");
        sb.append("  \"pp_base\": \"0x").append(Long.toHexString(ppBase)).append("\",\n");
        sb.append("  \"dispatch_base\": \"0x").append(Long.toHexString(dispatchBase)).append("\",\n");
        sb.append("  \"thr_base\": \"0x").append(Long.toHexString(thrBase)).append("\",\n");
        sb.append("  \"stack_base\": \"0x").append(Long.toHexString(stackBase)).append("\",\n");
        sb.append("  \"pp_slots\": ").append(ppSlots).append(",\n");
        sb.append("  \"objects_dumped\": ").append(objects.size()).append(",\n");
        sb.append("  \"bytes_total\": ").append(bytesTotal).append(",\n");
        sb.append("  \"regions\": [\n");
        for (int i = 0; i < regions.size(); i++) {
            MemoryRegion r = regions.get(i);
            sb.append("    {\"name\": \"").append(r.name)
              .append("\", \"start\": \"0x").append(Long.toHexString(r.addr))
              .append("\", \"end\": \"0x").append(Long.toHexString(r.addr + r.size))
              .append("\", \"size\": ").append(r.size)
              .append(", \"perms\": ").append(r.perms)
              .append(", \"sha256\": \"").append(sha256(r.data)).append("\"}")
              .append(i + 1 < regions.size() ? ",\n" : "\n");
        }
        sb.append("  ],\n");
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        for (ObjectRecord o : objects) {
            bos.write(o.data, 0, o.data.length);
        }
        sb.append("  \"object_graph_bodies_sha256\": \"").append(sha256(bos.toByteArray())).append("\"\n");
        sb.append("}\n");
        return sb.toString();
    }
}
