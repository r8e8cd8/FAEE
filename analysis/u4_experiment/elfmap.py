from __future__ import annotations
import struct, sys

class ELF:
    def __init__(self, path):
        self.data = open(path,'rb').read()
        d = self.data
        assert d[:4] == b'\x7fELF'
        self.is64 = d[4] == 2
        e_phoff = struct.unpack_from('<Q', d, 0x20)[0]
        e_phentsize = struct.unpack_from('<H', d, 0x36)[0]
        e_phnum = struct.unpack_from('<H', d, 0x38)[0]
        self.loads = []  # (vaddr, memsz, offset, filesz, flags)
        for i in range(e_phnum):
            o = e_phoff + i*e_phentsize
            p_type, p_flags = struct.unpack_from('<II', d, o)
            p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from('<QQQQQ', d, o+8)
            if p_type == 1:
                self.loads.append((p_vaddr, p_memsz, p_offset, p_filesz, p_flags))
    def off_to_va(self, off):
        for va, memsz, fo, filesz, fl in self.loads:
            if fo <= off < fo+filesz:
                return va + (off - fo)
        return None
    def va_to_off(self, va):
        for v, memsz, fo, filesz, fl in self.loads:
            if v <= va < v+filesz:
                return fo + (va - v)
        return None
    def va_to_off_rw(self, va):
        for v, memsz, fo, filesz, fl in self.loads:
            if v <= va < v+memsz:
                if va < v+filesz: return fo + (va - v)
                return None  # bss
        return None

if __name__ == '__main__':
    e = ELF(sys.argv[1])
    for off in map(lambda x:int(x,16), sys.argv[2:]):
        print(hex(off), '->', hex(e.off_to_va(off) or 0))
