package com.faee.unidbg.emulator;

import com.faee.unidbg.arm.Arm64Regs;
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
    /** ARM64 prctl；Unidbg 0.9.9 已实现 nr=167，但 lookupswitch 缺 PR_GET_NAME(16)。 */
    private static final int SYS_PRCTL = 167;
    /** linux/prctl.h: PR_GET_NAME = 16。 */
    private static final int PR_GET_NAME = 16;
    /** 超过此长度才拦截（4GiB）。Unidbg int length 表达不了。 */
    private static final long THRESHOLD = 0x1_0000_0000L;

    private long intercepted = 0;
    private long munmapIntercepted = 0;
    private long fixedRemapIntercepted = 0;
    private long lastFixedRemapAddr = 0;
    private long lastFixedRemapLength = 0;
    private long lastFixedRemapProt = 0;
    private long prctlIntercepted = 0;
    private int lastPrctlOption = -1;
    private long lastPrctlBuffer = 0;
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
        if (nr == SYS_PRCTL) {
            return handlePrctl(emulator);
        }
        if (nr != SYS_MMAP) {
            return false;
        }
        Backend backend = emulator.getBackend();
        long addr;
        long length;
        long prot;
        long flags;
        try {
            addr = reg(backend, 0);   // x0 = addr
            length = reg(backend, 1); // x1 = length (64 位真值)
            prot = reg(backend, 2);   // x2 = prot
            flags = reg(backend, 3);  // x3 = flags
        } catch (Throwable t) {
            lastError = "reg_read: " + t;
            return false;
        }
        // Dart 在 reserved compressed heap 内用 MAP_FIXED mmap 子区间改权限。
        // Unidbg 默认 mmap 对已映射地址直接 mem_map 会失败；这里等价改成 mem_protect。
        if (length < THRESHOLD) {
            return handleFixedRemap(emulator, backend, addr, length, prot, flags);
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
            // 关键修正：Unicorn ARM64 的 X0 寄存器 ID 是 199（UC_ARM64_REG_X0），
            // 0 是 UC_ARM64_REG_INVALID。写 0 不会改 X0，Dart 会继续把 mmap 入参 addr=0
            // 当作返回地址，GenericMapAligned 因此算出 aligned_base=0 并 FATAL。
            Arm64Regs.writeX(backend, 0, base);
            lastAddr = base;
            lastError = null;
            return true; // 消费：hook 直接 return，不再进 mmap2 截断路径
        } catch (Throwable t) {
            lastError = "mem_map: " + t.getClass().getSimpleName() + ": " + t.getMessage();
            // 映射失败时不伪造成功：按 Linux mmap 语义返回 MAP_FAILED(-1)，消费掉避免截断路径再报错。
            Arm64Regs.writeX(backend, 0, -1L);
            return true;
        }
    }

    /** Linux MAP_FIXED = 0x10。 */
    private static final long MAP_FIXED = 0x10L;

    /**
     * 小 mmap 若带 MAP_FIXED 且落在我们建立的 8GiB 保留区内，等价于 mprotect：
     * Linux 会替换该区间映射，Unidbg 默认路径会因"已映射"报错，故用 mem_protect 保持语义。
     * 不满足条件时返回 false，原样交回 Unidbg handler。
     */
    private boolean handleFixedRemap(Emulator<?> emulator, Backend backend,
                                     long addr, long length, long prot, long flags) {
        if ((flags & MAP_FIXED) == 0 || lastAddr == 0 || length <= 0) {
            return false;
        }
        if (addr < lastAddr || addr >= lastAddr + lastLength) {
            return false;
        }
        long page = emulator.getPageAlign();
        long aligned = (length + page - 1) & ~((long) page - 1);
        if (addr + aligned > lastAddr + lastLength) {
            return false;
        }
        fixedRemapIntercepted++;
        lastFixedRemapAddr = addr;
        lastFixedRemapLength = aligned;
        lastFixedRemapProt = prot;
        try {
            backend.mem_protect(addr, aligned, (int) prot);
            Arm64Regs.writeX(backend, 0, addr);
            return true;
        } catch (Throwable t) {
            lastError = "fixed mmap mem_protect: " + t.getClass().getSimpleName() + ": " + t.getMessage();
            Arm64Regs.writeX(backend, 0, -1L);
            return true;
        }
    }

    /**
     * Unidbg 0.9.9 的 prctl lookupswitch 只支持 15/38/41/0x53564d41/0x59616d61，
     * 缺 PR_GET_NAME(16)；Dart 初始化会用它取线程名。
     * 这里只补这个已观测到的选项：往 x1 指向的 16 字节缓冲写入固定线程名并返回 0；
     * 其他 option 一律 false 交回默认 handler，真实报 UnsupportedOperationException，不伪造成功。
     */
    private boolean handlePrctl(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        int option = (int) Arm64Regs.readX(backend, 0);
        if (option != PR_GET_NAME) {
            return false;
        }
        long buf = Arm64Regs.readX(backend, 1);
        prctlIntercepted++;
        lastPrctlOption = option;
        lastPrctlBuffer = buf;
        try {
            byte[] name = new byte[16];
            byte[] value = "FAEE-U11".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            System.arraycopy(value, 0, name, 0, value.length);
            backend.mem_write(buf, name);
            Arm64Regs.writeX(backend, 0, 0L);
            return true;
        } catch (Throwable t) {
            lastMunmapError = "prctl PR_GET_NAME write: " + t;
            Arm64Regs.writeX(backend, 0, -1L);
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
            Arm64Regs.writeX(backend, 0, 0L); // munmap 成功返回 0（必须写真实 X0）
            lastError = null;
            return true;
        } catch (Throwable t) {
            // Linux munmap 对未映射区间返回 0（不是错误）；这里未命中我们映射的区属此情况。
            // 仅在地址落在我们建立的 large-mmap 区内时才记为真实失败。
            boolean inOurRegion = addr >= lastAddr && addr < lastAddr + lastLength;
            lastMunmapError = "munmap mem_unmap: " + t.getClass().getSimpleName() + ": " + t.getMessage();
            Arm64Regs.writeX(backend, 0, inOurRegion ? -1L : 0L);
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

    public long fixedRemapIntercepted() {
        return fixedRemapIntercepted;
    }

    public long lastFixedRemapAddr() {
        return lastFixedRemapAddr;
    }

    public long lastFixedRemapLength() {
        return lastFixedRemapLength;
    }

    public long lastFixedRemapProt() {
        return lastFixedRemapProt;
    }

    public long prctlIntercepted() {
        return prctlIntercepted;
    }

    public int lastPrctlOption() {
        return lastPrctlOption;
    }

    public long lastPrctlBuffer() {
        return lastPrctlBuffer;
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
