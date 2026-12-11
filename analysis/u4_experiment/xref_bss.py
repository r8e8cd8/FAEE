from __future__ import annotations

from pathlib import Path as _Path
_ROOT = _Path(__file__).resolve().parents[2]
# 扫描 adrp+add / adrp+ldr / adr 对 RW 数据地址的引用,评估可识别性
import sys, re, struct
sys.path.insert(0, str(_ROOT / "analysis/u4_experiment"))
from elfmap import ELF
import xref as X

SO = str(_ROOT / "analysis/ebaymotors/lib/arm64-v8a/libflutter.so")

TARGETS = {
    0xa86fd8: 'flags.initialized_',
    0xa83080: 'flags.precompiled_mode',
    0xa83070: 'flags.interpret_irregexp',
    0xa7f400: 'sentinels.null_',
    0xa88638: 'support.vm_isolate_',
    0xa7fa10: 'support.lse_flag',
    0xa7f9a8: 'support.emutls_wrapper',
    0x44fbb4: 'support.emutls_get_address',
    0x8f6930: 'support.reverse_pc_lookup',
    0x905534: 'dlrt[0]',
    0x9058a8: 'dlrt[1]',
}

def decode_adr(word, insn_va):
    if (word & 0x9F000000) != 0x10000000:
        return None
    rd = word & 0x1F
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= (1 << 21)
    return rd, insn_va + imm

def decode_ldr_imm(word):
    # LDR (immediate, unsigned offset) 64-bit: 11111001 01
    if (word >> 22) != 0x3E5:  # 0b1111100101
        return None
    rt = word & 0x1F
    rn = (word >> 5) & 0x1F
    imm = ((word >> 10) & 0xFFF) << 3
    return rt, rn, imm

def main():
    e = ELF(SO)
    refs = {t: [] for t in TARGETS}
    for va, memsz, fo, filesz, fl in e.loads:
        if not (fl & 1):
            continue
        data = e.data[fo:fo+filesz]
        n = len(data) - 3
        i = 0
        while i < n:
            insn = va + i
            w = struct.unpack_from('<I', data, i)[0]
            a = X.decode_adrp(w, insn)
            rd = rn = page = None
            if a:
                rd, page = a
                base = page
            else:
                ad = decode_adr(w, insn)
                if ad:
                    rd, base = ad
                else:
                    i += 4; continue
            # look ahead for add/ldr using rd
            for j in range(1, 8):
                if i + 4*j >= n:
                    break
                w2 = struct.unpack_from('<I', data, i+4*j)[0]
                add = X.decode_add_imm(w2)
                if add and add[1] == rd and add[0] == rd:
                    t = base + add[2]
                    if t in refs:
                        refs[t].append((insn, 'adrp/adr+add'))
                    break
                ldr = decode_ldr_imm(w2)
                if ldr and ldr[1] == rd:
                    t = base + ldr[2]
                    if t in refs:
                        refs[t].append((insn, 'adrp/adr+ldr'))
                    break
                # register overwrite breaks dependency chain
                if X.decode_add_imm(w2) is None and (w2 >> 24) in (0xAA, 0x2A, 0x4A, 0x8B, 0xEB):
                    break
            i += 4
    for t, name in sorted(TARGETS.items(), key=lambda kv: kv[1]):
        r = refs[t]
        print(f'{name} {hex(t)}: {len(r)} refs')
        for insn, kind in r[:12]:
            print('   ', hex(insn), kind)

if __name__ == '__main__':
    main()
