package com.faee.unidbg.snapshot;

import com.github.unidbg.arm.backend.Backend;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * 把快照区域映射进 Unidbg 内存。
 *
 * 地址布局决策（U3）：采用「真机地址布局」—— 所有区域按真机绝对地址原样映射，
 * 与 E26 Unicorn 回放一致，因此 原始地址 == 模拟地址，零重定位。
 *
 * 重叠语义与 E26 Python 保持一致：PP / dispatch / THR / heap 对象互相重叠
 * （例如 PP 表位于 heap 跨度内），映射时取并集一次性映射，写入顺序为
 * PP → dispatch → THR → 对象图（后写者生效）。
 *
 * 代价：libapp.so 不能走 Unidbg DalvikVM loader（它加载到自己分配的基址），
 * 而是由 ElfSegmentMapper 按真机 bias_app 映射 PT_LOAD 段（libapp.so 0 重定位、0 导入，映射即完整）。
 */
public final class SnapshotMemoryMapper {

    /** 一个已映射的连续区间。 */
    public static final class MappedRange {
        public final String name;
        public final long start;
        public final long end;
        public final int perms;

        MappedRange(String name, long start, long end, int perms) {
            this.name = name; this.start = start; this.end = end; this.perms = perms;
        }
    }

    private final Backend backend;
    private final long page;
    private final List<MappedRange> mapped = new ArrayList<>();

    public SnapshotMemoryMapper(Backend backend) {
        this.backend = backend;
        // 不用 backend.getPageSize()：Emulator 未初始化阶段 Unicorn2 后端返回 0
        this.page = 0x1000L;
    }

    private long alignDown(long x) {
        return x & ~(page - 1);
    }

    private long alignUp(long x) {
        return (x + page - 1) & ~(page - 1);
    }

    private void mapRange(String name, long start, long end, int perms) {
        for (MappedRange m : mapped) {
            boolean overlaps = start < m.end && m.start < end;
            if (name.equals(m.name)) {
                if (m.start == start && m.end == end) {
                    return;   // 幂等：同名同区间不重复映射
                }
                throw new IllegalStateException("区域 " + name + " 以不同区间被重复映射");
            }
            if (overlaps) {
                throw new IllegalStateException(String.format(
                        "区域 %s [0x%x,0x%x) 与 %s [0x%x,0x%x) 重叠——请先 mapUnion 再按序写入",
                        name, start, end, m.name, m.start, m.end));
            }
        }
        backend.mem_map(start, end - start, perms);
        mapped.add(new MappedRange(name, start, end, perms));
    }

    /** 映射一个不与其他区域重叠的快照区域，并写入原始内存数据。 */
    public void mapRegion(MemoryRegion r) {
        mapRange(r.name, alignDown(r.addr), alignUp(r.addr + r.size), r.perms);
        backend.mem_write(r.addr, r.data);
    }

    public void mapZeroed(String name, long start, long end, int perms) {
        mapRange(name, alignDown(start), alignUp(end), perms);
    }

    /** 登记由其他途径（如 ElfSegmentMapper）直接映射进 backend 的区间，供 isMapped 查询。 */
    public void recordExternal(String name, long start, long end) {
        long s = alignDown(start);
        long e = alignUp(end);
        for (MappedRange m : mapped) {
            if (start < m.end && m.start < end) {
                return;   // 已有登记覆盖，不重复记录
            }
        }
        mapped.add(new MappedRange(name, s, e, 0));
    }

    /**
     * E26 语义的快照恢复：
     * 1) 对 pp/dispatch/thr/heap 四个区域求并集，逐段映射（RW）；
     * 2) 按 PP → dispatch → THR → 对象图 的顺序写入（与 E26 Python 一致，后写者生效）。
     */
    public void restoreSnapshot(SnapshotManifest mf) {
        List<long[]> union = new ArrayList<>();
        for (MemoryRegion r : mf.regions) {
            long s = alignDown(r.addr);
            long e = alignUp(r.addr + r.size);
            // 与已有区间合并（输入必然重叠成少数几个连续段）
            List<long[]> next = new ArrayList<>();
            for (long[] seg : union) {
                if (s <= seg[1] && seg[0] <= e) {
                    s = Math.min(s, seg[0]);
                    e = Math.max(e, seg[1]);
                } else {
                    next.add(seg);
                }
            }
            next.add(new long[]{s, e});
            union = next;
        }
        for (long[] seg : union) {
            backend.mem_map(seg[0], seg[1] - seg[0], SnapshotReader.RW);
            mapped.add(new MappedRange("union", seg[0], seg[1], SnapshotReader.RW));
        }
        // 写入顺序：PP → dispatch → THR → 对象体（E26 Python 顺序）
        MemoryRegion pp = SnapshotValidator.region(mf, "pp");
        MemoryRegion disp = SnapshotValidator.region(mf, "dispatch");
        MemoryRegion thr = SnapshotValidator.region(mf, "thr");
        backend.mem_write(pp.addr, pp.data);
        backend.mem_write(disp.addr, disp.data);
        backend.mem_write(thr.addr, thr.data);
        for (SnapshotManifest.ObjectRecord o : mf.objects) {
            backend.mem_write(o.addr, o.data);
        }
    }

    /** 回读并与快照逐字节比较。重叠区域请改用 verifyNonOverlapped。 */
    public boolean verifyRegion(MemoryRegion r) throws IOException {
        return java.util.Arrays.equals(backend.mem_read(r.addr, r.size), r.data);
    }

    /**
     * 回读区域字节，但跳过被 covered 覆盖的地址段（重叠时后写者生效，先写者的字节不再可验）。
     * covered：地址 -> 长度（如对象图索引）。
     */
    public boolean verifyNonOverlapped(MemoryRegion r, java.util.Map<Long, Integer> covered)
            throws IOException {
        byte[] actual = backend.mem_read(r.addr, r.size);
        // 构造被覆盖掩码
        boolean[] mask = new boolean[r.size];
        for (java.util.Map.Entry<Long, Integer> e : covered.entrySet()) {
            long s = e.getKey();
            if (s + e.getValue() <= r.addr || s >= r.addr + r.size) {
                continue;
            }
            int from = (int) Math.max(0, s - r.addr);
            int to = (int) Math.min(r.size, s - r.addr + e.getValue());
            java.util.Arrays.fill(mask, from, to, true);
        }
        for (int i = 0; i < r.size; i++) {
            if (mask[i]) {
                continue;
            }
            if (actual[i] != r.data[i]) {
                return false;
            }
        }
        return true;
    }

    public boolean isMapped(long addr) {
        for (MappedRange m : mapped) {
            if (addr >= m.start && addr < m.end) {
                return true;
            }
        }
        return false;
    }

    public String layoutReport() {
        StringBuilder sb = new StringBuilder();
        for (MappedRange m : mapped) {
            sb.append(String.format("  %-10s [0x%x, 0x%x) perms=%d%n", m.name, m.start, m.end, m.perms));
        }
        return sb.toString();
    }

    public long toEmulated(long original) {
        return original;
    }

    public long toOriginal(long emulated) {
        return emulated;
    }
}
