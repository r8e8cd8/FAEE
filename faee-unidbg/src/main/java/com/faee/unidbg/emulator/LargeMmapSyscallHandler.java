package com.faee.unidbg.emulator;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.memory.SvcMemory;

/**
 * U11 关卡 A 拦截：只处理 Dart VirtualMemory::Reserve 的超大 mmap。
 *
 * 根因（docs/U11_GATE_A_MMAP_ROOTCAUSE.md）：Unidbg 0.9.9 的 ARM64SyscallHandler.mmap
 * 把 x1(length) 用 Number.intValue() 截成 32 位，0x1fffff000(8GiB-4KiB) 变 -4096，
 * 传给 Memory.mmap2(JIIIII) 的 int length 后触发 UC_ERR_ARG。
 *
 * 本类用后端原生的 Backend.mem_map(long, long, int)（Unicorn uc_mem_map 签名，
 * size 为 64 位）直接完成映射，并把返回地址写回 x0，然后返回 true 消费该 syscall，
 * 使默认 mmap handler 的 int 截断路径不再执行。
 *
 * 纪律：
 *  - 只在 nr==222(ARM64 mmap) 且 64 位 length >= 4GiB 时拦截；其他 syscall 一律 false 原样转发。
 *  - 前端语义保持一致：addr=0 时由后端选择基址（mem_map 用 Unidbg 的 MMAP 基址策略）。
 *  - 这属于"补环境"：即使关卡 A 通过，EnvLedger 必须记账，结果不标 clean。
 */
public final class LargeMmapSyscallHandler extends ARM64SyscallHandler {

    /** ARM64 Linux syscall 号。 */
    private static final int SYS_MMAP = 222;
    private static final int SYS_MUNMAP = 215;
    /** 超过此长度才拦截（4GiB）。Unidbg int length 表达不了。 */
    private static final long THRESHOLD = 0x1_0000_0000L;

    private long intercepted = 0;
    private long munmapIntercepted = 0;
    private long lastAddr = 0;
    private long lastLength = 0;
    private long lastProt = 0;
    private String lastError = null;
    private String lastMunmapError = null;

    public LargeMmapSyscallHandler(SvcMemory svcMemory) {
        super(svcMemory);
    }

    @Override
    protected boolean handleSyscall(Emulator<?> emulator, int nr) {
        if (nr == SYS_MUNMAP) {
            return handleMunmap(emulator);
        }
        if (nr != SYS_MMAP) {
            return false;
        }
        Backend backend = emulator.getBackend();
        long addr;
        long length;
        long prot;
        try {
            addr = reg(backend, 0);   // x0 = addr
            length = reg(backend, 1); // x1 = length (64 位真值)
            prot = reg(backend, 2);   // x2 = prot
        } catch (Throwable t) {
            lastError = "reg_read: " + t;
            return false;
        }
        if (length < THRESHOLD) {
            return false; // 小 mmap 走 Unidbg 原生路径（语义一致）
        }

        intercepted++;
        lastLength = length;
        lastProt = prot;

        // 页对齐（Dart Reserve 请求天然页对齐；不对齐则向下取整映射到页边界）
        long page = emulator.getPageAlign();
        long aligned = (length + page - 1) & ~((long) page - 1);
        // Dart 压缩指针堆要求地址落在低 8GB。实测可用基址（U11MmapBaseProbe）：
        // 0x80000000/0x200000000 失败，0x100000000(4GB) 成功 —— 选它。
        long base = addr == 0 ? 0x0000_0001_0000_0000L : (addr & ~((long) page - 1));

        try {
            // 后端原生 64 位 size；Unidbg 的 int-length mmap2 被完全绕过。
            backend.mem_map(base, aligned, (int) prot);
            backend.reg_write(0, base); // x0 = 返回地址
            lastAddr = base;
            lastError = null;
            return true; // 消费：hook 直接 return，不再进 mmap2 截断路径
        } catch (Throwable t) {
            lastError = "mem_map: " + t.getClass().getSimpleName() + ": " + t.getMessage();
            // 映射失败时不消费，让默认 handler 走原路径真实报错（不伪造成功）
            backend.reg_write(0, -1L);
            return true;
        }
    }

    /**
     * munmap 的 length 同样被 Unidbg 用 intValue 截断（Memory.munmap(JI)）。
     * 0xfffff000 这类长度作为 int 为负，必须走后端原生的 mem_unmap(long, long)。
     */
    private boolean handleMunmap(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        long addr;
        long length;
        try {
            addr = reg(backend, 0);   // x0 = addr
            length = reg(backend, 1); // x1 = length (64 位真值)
        } catch (Throwable t) {
            lastError = "munmap reg_read: " + t;
            return false;
        }
        // intValue 会变负的区间（>=2GiB）才需要拦截；小 munmap 走原生路径。
        if (length < 0x8000_0000L) {
            return false;
        }
        munmapIntercepted++;
        try {
            long page = emulator.getPageAlign();
            long aligned = (length + page - 1) & ~((long) page - 1);
            backend.mem_unmap(addr & ~((long) page - 1), aligned);
            backend.reg_write(0, 0L); // munmap 成功返回 0
            lastError = null;
            return true;
        } catch (Throwable t) {
            // Linux munmap 对未映射区间返回 0（不是错误）；这里未命中我们映射的区属此情况。
            // 仅在地址落在我们建立的 large-mmap 区内时才记为真实失败。
            boolean inOurRegion = addr >= lastAddr && addr < lastAddr + lastLength;
            lastMunmapError = "munmap mem_unmap: " + t.getClass().getSimpleName() + ": " + t.getMessage();
            backend.reg_write(0, inOurRegion ? -1L : 0L);
            return true;
        }
    }

    private static long reg(Backend b, int index) {
        Number v = b.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0 + index);
        return v == null ? 0 : v.longValue();
    }

    public long intercepted() {
        return intercepted;
    }

    public long munmapIntercepted() {
        return munmapIntercepted;
    }

    public long lastAddr() {
        return lastAddr;
    }

    public long lastLength() {
        return lastLength;
    }

    public long lastProt() {
        return lastProt;
    }

    public String lastError() {
        return lastError;
    }

    public String lastMunmapError() {
        return lastMunmapError;
    }
}
