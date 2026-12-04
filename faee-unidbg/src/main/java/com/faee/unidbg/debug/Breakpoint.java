package com.faee.unidbg.debug;

import java.util.function.Predicate;

/** 一个断点（步骤 15）。地址为模拟内存里的绝对地址。 */
public final class Breakpoint {
    public final long addr;
    public String label;
    public boolean enabled = true;
    /** 条件断点：对命中现场的寄存器求值，false 表示不停下。null = 无条件。 */
    public Predicate<RegisterSnapshot> condition;
    /** 实际停下的次数。 */
    public int hitCount;
    /** 最近一次停下的现场；尚未命中为 null。 */
    public RegisterSnapshot lastSnapshot;

    Breakpoint(long addr, String label) {
        this.addr = addr;
        this.label = label;
    }

    @Override
    public String toString() {
        return String.format("Breakpoint{addr=0x%x, label=%s, enabled=%s, hits=%d}",
                addr, label, enabled, hitCount);
    }
}
