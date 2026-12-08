package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

/**
 * Dart 3.12+ 72GiB compressed heap 虚拟预留后端的回归测试。
 *
 * 常量来源：Dart 3.12.2 / 3.13.3 virtual_memory_compressed.h（一致）：
 *   kGuardRegionSize=32GiB, kCompressedHeapSize=4GiB, kCompressedHeapAlignment=4GiB
 *   Reserve(size=68GiB, align=4GiB) → mmap(len=0x11fffff000=72GiB-4K)
 *   heap 真正起点 = aligned_base + 32GiB，只有 4GiB；前后 32GiB guard 永不 touch。
 *
 * Unicorn 后端单次映射上限约 16-24GiB，物理映射 72GiB 不可能；
 * 验证只映射真 heap 4GiB 段的策略可行（LargeMmapSyscallHandler 采用此策略）。
 */
public class U11LargeHeapVirtualReserveTest {

    private static final long GUARD = 0x8_0000_0000L;   // 32GiB
    private static final long HEAP = 0x1_0000_0000L;    // 4GiB
    private static final long BASE = 0x1_0000_0000L;    // 4GiB 对齐

    @Test
    public void testVirtualReserveHeapSegment() throws Exception {
        long heapBase = BASE + GUARD;
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.regress72g", true)) {
            // 真 heap 4GiB PROT_NONE 映射必须成功
            faee.backend().mem_map(heapBase, HEAP, 0x0);
            // 初始化期间写对象头：mprotect 子区间 + 读写回一致
            faee.backend().mem_protect(heapBase, 0x1000, 0x3);
            faee.backend().mem_write(heapBase, new byte[]{1, 2, 3, 4});
            assertArrayEquals(new byte[]{1, 2, 3, 4}, faee.backend().mem_read(heapBase, 4));
            // guard 低区必须未映射（若可读写说明布局错，Dart 会误用 guard 当 heap）
            boolean guardUnmapped = false;
            try {
                faee.backend().mem_read(BASE, 1);
            } catch (Throwable ignored) {
                guardUnmapped = true;
            }
            assertEquals("低 guard 区必须未映射", true, guardUnmapped);
        }
    }

    @Test
    public void testSingleMapCannotCover72G() throws Exception {
        // 记录后端能力上限：一次性 72GiB 必然失败，这是虚拟预留策略的存在理由。
        // 若将来 Unicorn 支持 72GiB 单次映射，此断言会失败并提示可简化策略。
        boolean failed = false;
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.regress72g.limit", true)) {
            try {
                faee.backend().mem_map(BASE, 0x11_ffff_f000L, 0x0);
            } catch (Throwable t) {
                failed = true;
            }
        }
        assertEquals("Unicorn 单次 72GiB 映射应失败（虚拟预留策略前提）", true, failed);
    }
}
