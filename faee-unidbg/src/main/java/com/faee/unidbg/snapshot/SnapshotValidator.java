package com.faee.unidbg.snapshot;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.LinkedHashMap;
import java.util.Map;

/** Dump 格式验证器：结构与元数据自洽性检查，全部通过才允许进入内存映射。 */
public final class SnapshotValidator {

    private SnapshotValidator() {
    }

    public static Map<String, Boolean> validate(SnapshotManifest mf) {
        Map<String, Boolean> c = new LinkedHashMap<>();
        c.put("schemas", "e25.snapshot/v1".equals(mf.schemaE25)
                && "e26.objectgraph/v1".equals(mf.schemaE26));

        // e25 与 e26 meta 必须相互一致（同一次采集的同一现场）
        c.put("meta_consistent", mf.biasApp == mf.biasAppE26
                && mf.heapBase == mf.heapBaseE26
                && mf.ppBase == mf.ppBaseE26
                && mf.thrBase == mf.thrBaseE26);

        long bytes = 0;
        boolean storedOffOk = true;
        boolean cidOk = true;
        boolean inHeap = true;
        boolean aligned = true;
        for (SnapshotManifest.ObjectRecord r : mf.objects) {
            bytes += r.size;
            storedOffOk &= r.storedOff == r.headerOff;
            int header = ByteBuffer.wrap(r.data).order(ByteOrder.LITTLE_ENDIAN).getInt(0);
            // 记录 cid 必须与对象头 (tags >> 12) & 0xFFFFF 一致
            cidOk &= ((header >> 12) & 0xFFFFF) == r.cid && r.size >= 8;
            inHeap &= r.addr >= mf.heapBase && r.addr + r.size <= mf.maxEnd;
            aligned &= (r.addr & 7) == 0;
        }
        c.put("objects_count", mf.objects.size() == mf.objectsDumped);
        c.put("objects_bytes", bytes == mf.bytesTotal);
        c.put("stored_off", storedOffOk);
        c.put("cid_matches_header", cidOk);
        c.put("objects_in_heap_span", inHeap);
        c.put("objects_aligned", aligned);
        c.put("objects_unique_addr", SnapshotReader.index(mf).size() == mf.objects.size());

        MemoryRegion pp = region(mf, "pp");
        MemoryRegion disp = region(mf, "dispatch");
        MemoryRegion thr = region(mf, "thr");
        c.put("region_sizes", pp != null && pp.size == SnapshotReader.PP_SIZE
                && disp != null && disp.size == SnapshotReader.DISPATCH_SIZE
                && thr != null && thr.size == SnapshotReader.THR_SIZE);
        c.put("pp_slots", pp != null && pp.size / 8 == mf.ppSlots);
        return c;
    }

    public static MemoryRegion region(SnapshotManifest mf, String name) {
        for (MemoryRegion r : mf.regions) {
            if (r.name.equals(name)) {
                return r;
            }
        }
        return null;
    }

    public static boolean allPass(Map<String, Boolean> checks) {
        for (Boolean b : checks.values()) {
            if (!b) return false;
        }
        return true;
    }

    public static void require(Map<String, Boolean> checks) throws IOException {
        if (!allPass(checks)) {
            throw new IOException("Snapshot 校验失败: " + checks);
        }
    }
}
