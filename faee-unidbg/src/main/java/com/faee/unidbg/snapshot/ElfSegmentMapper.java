package com.faee.unidbg.snapshot;

import com.github.unidbg.arm.backend.Backend;
import unicorn.UnicornConst;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

/**
 * 把 ELF 的 PT_LOAD 段按指定 bias 映射进模拟内存（不重定位、不解析符号）。
 * 仅用于 0 重定位 / 0 导入的自包含模块（libapp.so），目的是让快照里指向模块的指针保持有效。
 * 完整的 SO 加载请走 Unidbg 原生 loader（见 AndroidEnvironment.loadSo）。
 */
public final class ElfSegmentMapper {

    public static final int PT_LOAD = 1;
    public static final int PF_X = 1;
    public static final int PF_W = 2;
    public static final int PF_R = 4;

    public static final int ELFCLASS64 = 2;      // EI_CLASS @ 4
    public static final int EM_AARCH64 = 183;    // e_machine @ 0x12

    private ElfSegmentMapper() {
    }

    /** 返回每个已映射段的 [start, end)（页对齐）。段内容按文件偏移写入；memsz > filesz 的尾部（.bss）保持为 0。 */
    public static java.util.List<long[]> mapLoadSegments(Backend backend, Path elf, long bias) throws IOException {
        try (FileChannel ch = FileChannel.open(elf, StandardOpenOption.READ)) {
            if (ch.size() < 64) {
                throw new IOException("文件太小，不是 ELF: " + elf);
            }
            ByteBuffer head = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN);
            ch.read(head);
            if ((head.get(4) & 0xFF) != ELFCLASS64
                    || Short.toUnsignedInt(head.getShort(0x12)) != EM_AARCH64) {
                throw new IOException("不是 ELF64 AArch64: " + elf);
            }
            long phoff = head.getLong(0x20);
            int phentsize = Short.toUnsignedInt(head.getShort(0x36));
            int phnum = Short.toUnsignedInt(head.getShort(0x38));
            if (phnum == 0 || phentsize < 56) {
                throw new IOException("Program Header 表异常: entsize=" + phentsize + " num=" + phnum);
            }
            ByteBuffer ph = ByteBuffer.allocate(phentsize * phnum).order(ByteOrder.LITTLE_ENDIAN);
            ch.position(phoff);
            while (ph.hasRemaining()) {
                if (ch.read(ph) < 0) {
                    throw new IOException("Program Header 表读取不完整");
                }
            }
            // 不用 backend.getPageSize()：Emulator 未初始化阶段 Unicorn2 后端返回 0，
            // 会把所有对齐结果抹成 0。ELF 页对齐固定用 0x1000。
            long pageSize = 0x1000L;
            java.util.List<long[]> ranges = new ArrayList<>();
            for (int i = 0; i < phnum; i++) {
                ph.position(i * phentsize);
                int type = ph.getInt();
                int flags = ph.getInt();
                long offset = ph.getLong();
                long vaddr = ph.getLong();
                // Elf64_Phdr: p_type(4) p_flags(4) p_offset(8) p_vaddr(8) p_paddr(8)
                //             p_filesz(8) p_memsz(8) p_align(8) —— p_paddr 必须跳过，否则字段错位
                ph.getLong();   // p_paddr
                long filesz = ph.getLong();
                long memsz = ph.getLong();
                if (type != PT_LOAD || memsz == 0) {
                    continue;
                }
                long start = (bias + vaddr) & ~(pageSize - 1);
                long end = (bias + vaddr + memsz + pageSize - 1) & ~(pageSize - 1);
                int prot = UnicornConst.UC_PROT_READ
                        | ((flags & PF_W) != 0 ? UnicornConst.UC_PROT_WRITE : 0)
                        | ((flags & PF_X) != 0 ? UnicornConst.UC_PROT_EXEC : 0);
                backend.mem_map(start, end - start, prot);
                ranges.add(new long[]{start, end});
                if (filesz > 0) {
                    ByteBuffer body = ByteBuffer.allocate((int) filesz).order(ByteOrder.LITTLE_ENDIAN);
                    ch.position(offset);
                    while (body.hasRemaining()) {
                        int got = ch.read(body);
                        if (got < 0) {
                            throw new IOException("段数据读取不完整: " + body.position() + "/" + filesz);
                        }
                    }
                    backend.mem_write(bias + vaddr, body.array());
                }
            }
            if (ranges.isEmpty()) {
                throw new IOException("未找到可映射的 PT_LOAD 段: " + elf);
            }
            return ranges;
        }
    }
}
