"""最小 ELF64 loader（只用 struct）：把真实 libapp.so 的 LOAD 段映射进 Unicorn。

与 unicorn_poc/e16_elf_loader.py 同源的最小子集；段间空隙不映射，越界访问会直接
报 UNMAPPED，不会静默读到 0。
"""
from __future__ import annotations

import struct

PT_LOAD = 1
PF_X, PF_W, PF_R = 1, 2, 4
PAGE = 0x1000


class ElfError(ValueError):
    pass


class Elf64:
    def __init__(self, data: bytes):
        self.data = data
        (self.e_ident, self.e_type, self.e_machine, _ver, self.e_entry, self.e_phoff,
         self.e_shoff, self.e_flags, self.e_ehsize, self.e_phentsize, self.e_phnum,
         self.e_shentsize, self.e_shnum, self.e_shstrndx) = \
            struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)
        if self.e_ident[:4] != b"\x7fELF" or self.e_ident[4] != 2 or self.e_ident[5] != 1:
            raise ElfError("不是 ELF64 little-endian")
        if self.e_machine != 183:
            raise ElfError("不是 AArch64（e_machine=%d）；sandbox 仅支持 arm64-v8a" % self.e_machine)
        self.phdrs = []
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            p_type, p_flags, p_offset, p_vaddr, _pa, p_filesz, p_memsz, p_align = \
                struct.unpack_from("<IIQQQQQQ", data, off)
            self.phdrs.append(dict(type=p_type, flags=p_flags, offset=p_offset, vaddr=p_vaddr,
                                   filesz=p_filesz, memsz=p_memsz, align=p_align, index=i))

    def seg_by_type(self, ptype: int):
        return [p for p in self.phdrs if p["type"] == ptype]


def load(elf: Elf64, base: int):
    from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn import UC_PROT_NONE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC

    def perm(flags):
        p = UC_PROT_NONE
        if flags & PF_R:
            p |= UC_PROT_READ
        if flags & PF_W:
            p |= UC_PROT_WRITE
        if flags & PF_X:
            p |= UC_PROT_EXEC
        return p

    def pages(start, size):
        return start & ~(PAGE - 1), (start + size + PAGE - 1) & ~(PAGE - 1)

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    segs = []
    for p in elf.seg_by_type(PT_LOAD):
        vstart = base + p["vaddr"]
        if p["align"] > PAGE and base % p["align"] != 0:
            raise ElfError("加载基址 0x%x 不满足 p_align=0x%x" % (base, p["align"]))
        ps, pe = pages(vstart, p["memsz"])
        try:
            uc.mem_map(ps, pe - ps, perm(p["flags"]))
        except UcError as e:
            raise ElfError("LOAD 段映射失败 [0x%x,0x%x): %s" % (ps, pe, e))
        uc.mem_write(vstart, elf.data[p["offset"]:p["offset"] + p["filesz"]])
        if p["memsz"] > p["filesz"]:
            uc.mem_write(vstart + p["filesz"], b"\0" * (p["memsz"] - p["filesz"]))
        segs.append(p)
    return uc, segs
