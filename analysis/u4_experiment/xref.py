from __future__ import annotations
import struct, sys

def iter_insns(data, off, count=None):
    # yield (file_off, word)
    for i in range(0, len(data)-3, 4):
        yield off+i, struct.unpack_from('<I', data, off+i)[0]

def decode_adrp(word, insn_va):
    # ADRP: bit31=1, bits28-24=10000
    if (word >> 31) != 1 or ((word >> 24) & 0x1F) != 0x10:
        return None
    rd = word & 0x1F
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20): imm -= (1 << 21)
    page = (insn_va & ~0xFFF) + (imm << 12)
    return rd, page

def decode_add_imm(word):
    # ADD (immediate) 64-bit: sf=1 op=0 S=0 100010
    if (word >> 23) != 0b100100010 or ((word>>22)&1): pass
    if ((word >> 24) & 0xFF) != 0x91:  # 100100010 shifted? use classic check
        return None
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    imm12 = (word >> 10) & 0xFFF
    sh = (word >> 22) & 1
    return rd, rn, imm12 << (12 if sh else 0)

def decode_cbnz_cbz(word):
    # CBZ/CBNZ 64-bit: sf 011010 x
    if (word >> 24) & 0x7F not in (0x34, 0x35):  # 0110100/0110101
        return None
    return ((word>>24)&1), (word & 0x1F)

def find_adrp_add_xrefs(data, seg_va, seg_off, target_va, window=8):
    hits = []
    n = len(data) - 3
    i = 0
    while i < n:
        word = struct.unpack_from('<I', data, i)[0]
        insn_va = seg_va + i
        a = decode_adrp(word, insn_va)
        if a:
            rd, page = a
            # scan forward a few insns for ADD with same Rd
            for j in range(1, window):
                w2 = struct.unpack_from('<I', data, i+4*j)[0]
                add = decode_add_imm(w2)
                if add and add[0] == rd and add[1] == rd:
                    if page + add[2] == target_va:
                        hits.append(insn_va)
                    break
        i += 4
    return hits

if __name__ == '__main__':
    import elfmap
    path, tva = sys.argv[1], int(sys.argv[2], 16)
    e = elfmap.ELF(path)
    # scan executable + rodata segments
    for va, memsz, fo, filesz, fl in e.loads:
        if not (fl & 1):  # not X
            if not (va <= tva < va+filesz):
                continue
        seg_off = max(0, fo)  # scan whole segment
        # limit scanning: use whole file segment
        data = e.data[fo:fo+filesz]
        hits = find_adrp_add_xrefs(data, va, fo, tva)
        print('segment', hex(va), 'hits:', [hex(h) for h in hits[:20]], 'total', len(hits))
