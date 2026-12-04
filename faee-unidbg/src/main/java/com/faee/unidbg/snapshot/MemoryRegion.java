package com.faee.unidbg.snapshot;

/** 快照中的一个内存区域：真机绝对地址、长度、权限与内容校验值。 */
public final class MemoryRegion {
    public final String name;
    public final long addr;
    public final int size;
    public final int perms;      // unicorn.UnicornConst.UC_PROT_*
    public final byte[] data;

    public MemoryRegion(String name, long addr, int perms, byte[] data) {
        this.name = name;
        this.addr = addr;
        this.perms = perms;
        this.data = data;
        this.size = data.length;
    }
}
