package com.faee.unidbg.debug;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.EventMemHook;

import java.util.ArrayList;
import java.util.List;

/**
 * 补环境引擎（Unidbg 工作流：缺什么补什么，但每一笔补都留痕）。
 *
 * 执行触达未映射内存时，按策略自动补页：
 *   OFF      不补——如实失败（铁律默认，防止静默出错）
 *   DATA_RW  数据读写缺页 → 补 RW 零页（函数访问快照外的数据时常用，零值语义可审计）
 *   ALL_RWX  数据 + 取指缺页 → 补 RWX 零页。取指补的是全零页，执行必然撞非法指令——
 *            它的意义是让失败发生在「下一跳」，从而暴露完整缺口链（JIT 边界的闭环采集需要这个）
 *
 * 每次补页都记录：地址、大小、触发类型、触发 PC。运行报告必须包含补页清单——
 * 带补页的执行结果永远不算 clean，调用方据此决定是否接受、是否回真机补采集。
 */
public final class EnvSupplement {

    public enum Policy { OFF, DATA_RW, ALL_RWX }

    /** 一笔补页记录。 */
    public static final class Fill {
        public final long page;      // 页对齐后的起始地址
        public final int size;       // 补的字节数（页对齐后）
        public final String kind;    // 触发类型：READ/WRITE/FETCH
        public final long pc;        // 触发时的 PC
        public final int perms;

        Fill(long page, int size, String kind, long pc, int perms) {
            this.page = page; this.size = size; this.kind = kind; this.pc = pc; this.perms = perms;
        }

        @Override
        public String toString() {
            return String.format("fill %s page=0x%x size=0x%x perms=%d pc=0x%x",
                    kind, page, size, perms, pc);
        }
    }

    public static final int UC_PROT_RW = unicorn.UnicornConst.UC_PROT_READ | unicorn.UnicornConst.UC_PROT_WRITE;
    public static final int UC_PROT_RWX = unicorn.UnicornConst.UC_PROT_ALL;
    public static final long PAGE = 0x1000L;
    /** 单次运行的补页上限，防止异常路径把地址空间刷爆。 */
    public static final int MAX_FILLS_PER_RUN = 64;

    private Policy policy = Policy.OFF;
    private final List<Fill> fills = new ArrayList<>();
    private final List<String> rejections = new ArrayList<>();

    public EnvSupplement(Policy policy) {
        this.policy = policy;
    }

    public void setPolicy(Policy p) {
        this.policy = p;
    }

    public Policy policy() {
        return policy;
    }

    public synchronized List<Fill> fills() {
        return new ArrayList<>(fills);
    }

    public synchronized List<String> rejections() {
        return new ArrayList<>(rejections);
    }

    public synchronized void clear() {
        fills.clear();
        rejections.clear();
    }

    public synchronized boolean isEmpty() {
        return fills.isEmpty();
    }

    public synchronized int count() {
        return fills.size();
    }

    /** 把补页清单渲染进执行报告。 */
    public synchronized String report() {
        StringBuilder sb = new StringBuilder();
        sb.append("补页 ").append(fills.size()).append(" 笔，拒绝 ").append(rejections.size()).append(" 笔\n");
        for (Fill f : fills) {
            sb.append("  ").append(f).append('\n');
        }
        for (String r : rejections) {
            sb.append("  [拒绝] ").append(r).append('\n');
        }
        return sb.toString();
    }

    /**
     * 未映射事件处理入口。返回 true 表示已补页、执行可继续；false 表示拒绝（交回错误路径）。
     * kind: "READ"/"WRITE"/"FETCH"。
     */
    public synchronized boolean handle(Backend backend, long addr, int size,
                                       EventMemHook.UnmappedType type, long pc) {
        boolean fetch = type == EventMemHook.UnmappedType.Fetch;
        if (policy == Policy.OFF || (fetch && policy != Policy.ALL_RWX)) {
            rejections.add(String.format("%s addr=0x%x pc=0x%x（策略 %s）", type, addr, pc, policy));
            return false;
        }
        if (fills.size() >= MAX_FILLS_PER_RUN) {
            rejections.add(String.format("%s addr=0x%x pc=0x%x（超过单次补页上限 %d）",
                    type, addr, pc, MAX_FILLS_PER_RUN));
            return false;
        }
        long page = addr & ~(PAGE - 1);
        long end = (addr + Math.max(size, 1) + PAGE - 1) & ~(PAGE - 1);
        int perms = fetch ? UC_PROT_RWX : UC_PROT_RW;
        backend.mem_map(page, end - page, perms);
        fills.add(new Fill(page, (int) (end - page), type.name(), pc, perms));
        return true;
    }
}
