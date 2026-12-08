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
 * Dart 3.12+ 适配：Reserve 从 8GiB 涨到 72GiB（guard 32G + heap 4G + guard 32G）。
 * Unicorn 后端单次映射上限约 16-24GiB，物理映射 72GiB 不可能；但 guard 区永远不被 touch，
 * 只映射 [base+32GiB, +4GiB) 真 heap 段，向 Dart 写回 base 作为 reserve 起点。
 * 这是"虚拟预留"：Dart 拿到完整 68GiB 逻辑区间，后端只提交真正在用的 4GiB。
 *
 * 纪律：
 *  - 只在 nr==222(ARM64 mmap) 且 64 位 length >= 4GiB 时拦截；其他 syscall 一律 false 原样转发。
 *  - 前端语义保持一致：addr=0 时选 4GiB 对齐的低地址 base（compressed pointer 解码约束）。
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

    /**
     * Dart 3.12+ compressed heap 布局（virtual_memory_compressed.h，3.12.2/3.13.3 一致）：
     *   kGuardRegionSize=32GiB, kCompressedHeapSize=4GiB, kCompressedHeapAlignment=4GiB
     *   Reserve(size=32*2+4=68GiB, align=4GiB) → mmap(len=68+4-4K=72GiB-4K=0x11fffff000)
     *   heap 真正起点 = aligned_base + 32GiB，只有 4GiB；前后 32GiB 是 PROT_NONE guard。
     * Unicorn 后端单次映射上限约 16-24GiB，物理映射 72GiB 不可能；
     * 但 guard 区永远不被 touch，只需实映射 [base+32GiB, base+32GiB+4GiB) 这段真 heap。
     */
    private static final long DART3_GUARD = 0x8_0000_0000L;  // 32GiB
    private static final long DART3_HEAP = 0x1_0000_0000L;   // 4GiB
    /** 判定为大 guard+heap 布局的阈值：>=68GiB（旧版 8GiB 走原路径）。 */
    private static final long DART3_RESERVE_MIN = 0x11_0000_0000L; // 68GiB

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
    /** Dart 3.12+ 真 heap 起点 = lastAddr + 32GiB；旧版 = lastAddr（见 dart3Layout）。 */
    private long lastHeapBase = 0;
    /** 本次大 mmap 是否采用 Dart 3.12+ guard+heap 虚拟预留布局。 */
    private boolean dart3Layout = false;
    /** 实映射的 heap 段长度（旧版=整个 reserve，3.12+=4GiB）。 */
    private long lastMappedLength = 0;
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

        // 是否 Dart 3.12+ 的 72GiB guard+heap 布局。
        dart3Layout = length >= DART3_RESERVE_MIN;
        // 真正要实映射的区间：3.12+ 是 [base+32GiB, +4GiB)，旧版是 [base, aligned)。
        long mapAddr = dart3Layout ? base + DART3_GUARD : base;
        long mapLen = dart3Layout ? DART3_HEAP : aligned;

        try {
            // 后端原生 64 位 size；Unidbg 的 int-length mmap2 被完全绕过。
            // 3.12+ 只映射真 heap 4GiB，guard 区是地址占位、Dart 从不 touch，无需后端映射。
            backend.mem_map(mapAddr, mapLen, (int) prot);
            // 关键修正：Unicorn ARM64 的 X0 寄存器 ID 是 199（UC_ARM64_REG_X0），
            // 0 是 UC_ARM64_REG_INVALID。写 0 不会改 X0，Dart 会继续把 mmap 入参 addr=0
            // 当作返回地址，GenericMapAligned 因此算出 aligned_base=0 并 FATAL。
            // 写回 base（不是 mapAddr）：Dart GenericMapAligned 拿到 reserve 起点，
            // 自己加 kGuardRegionSize 得到 heap 起点，与真实映射一致。
            Arm64Regs.writeX(backend, 0, base);
            lastAddr = base;
            lastHeapBase = mapAddr;
            lastMappedLength = mapLen;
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
        if ((flags & MAP_FIXED) == 0 || lastHeapBase == 0 || length <= 0) {
            return false;
        }
        // 范围判断用实映射段（3.12+ 是 [base+32GiB, +4GiB)，旧版是整个 reserve）。
        long mappedEnd = lastHeapBase + lastMappedLength;
        if (addr < lastHeapBase || addr >= mappedEnd) {
            return false;
        }
        long page = emulator.getPageAlign();
        long aligned = (length + page - 1) & ~((long) page - 1);
        if (addr + aligned > mappedEnd) {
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
            boolean inOurRegion = lastHeapBase != 0
                    && addr >= lastHeapBase && addr < lastHeapBase + lastMappedLength;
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

    /** Dart 3.12+ guard+heap 布局时为 true（reserve 72GiB，真 heap 4GiB 在 +32GiB）。 */
    public boolean isDart3Layout() {
        return dart3Layout;
    }

    /** 真 heap 起点：旧版 = lastAddr，3.12+ = lastAddr + 32GiB。供 compressed pointer 解码。 */
    public long lastHeapBase() {
        return lastHeapBase;
    }

    /** 实映射长度：旧版 = reserve 全长，3.12+ = 4GiB。 */
    public long lastMappedLength() {
        return lastMappedLength;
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
