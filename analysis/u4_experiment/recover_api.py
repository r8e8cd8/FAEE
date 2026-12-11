from __future__ import annotations

from pathlib import Path as _Path
_ROOT = _Path(__file__).resolve().parents[2]
# 遮蔽实验：从剥离版 libflutter.so 反推 Dart C API 包装函数入口。
# 只用导出表(几乎没有)、字符串、机器码；真值仅用于最后的比对验证。
import sys, re, json, struct
sys.path.insert(0, str(_ROOT / "analysis/u4_experiment"))
from elfmap import ELF
import xref as X

SO = str(_ROOT / "analysis/ebaymotors/lib/arm64-v8a/libflutter.so")
PROF = str(_ROOT / "flutter-aot-inspector/profiles/ebay-arm64.vm.json")

RET = 0xD65F03C0

def cstr(e, va):
    off = e.va_to_off(va)
    if off is None:
        return None
    m = re.match(rb'[\x20-\x7e]{4,120}', e.data[off:off+120])
    return m.group().decode() if m else None

def build_pairs(e):
    pairs = []
    for va, memsz, fo, filesz, fl in e.loads:
        if not (fl & 1):
            continue
        data = e.data[fo:fo+filesz]
        for i in range(0, len(data)-3, 4):
            insn = va + i
            w = struct.unpack_from('<I', data, i)[0]
            a = X.decode_adrp(w, insn)
            if a:
                rd, page = a
                for j in range(1, 8):
                    if i + 4*j >= len(data):
                        break
                    w2 = struct.unpack_from('<I', data, i+4*j)[0]
                    add = X.decode_add_imm(w2)
                    if add and add[0] == rd and add[1] == rd:
                        pairs.append((insn, page + add[2]))
                        break
    return pairs

def find_func_start(e, ref_va, data_seg):
    # 从引用点向后回扫：函数边界 = ret 后紧跟 prologue(stp x*, x30 / sub sp)
    va, memsz, fo, filesz, fl = data_seg
    off = fo + (ref_va - va)
    best = None
    i = off & ~3
    lo = off - 0x2000
    while i > lo:
        w = struct.unpack_from('<I', e.data, i)[0]
        if w == RET:
            # candidate entry = next insn
            nxt = i + 4
            wn = struct.unpack_from('<I', e.data, nxt)[0]
            if (wn & 0xFFC003E0) in (0xA9000000,) or (wn >> 22) == 0xA9B or (wn & 0xFFFF8000) == 0xD1000000 or (wn & 0xFFE00000) == 0xA9800000:
                if best is None:
                    best = va + (nxt - fo)
        i -= 4
    return best

def main():
    e = ELF(SO)
    exec_segs = [s for s in e.loads if s[4] & 1]
    print('building adrp+add pairs over text...')
    pairs = build_pairs(e)
    print('pairs:', len(pairs))

    # 收集 API 区引用（用 Dart_Initialize 的已知可恢复性先定位 API 区间：
    # 方法：所有引用 "expects there to be a current isolate" 模板字符串的指令，
    # 模板被 %s 化后每个包装函数引用自己的名字。API 区 = 这些引用的最小-最大范围。
    tmpl_refs = []
    for insn, tgt in pairs:
        s = cstr(e, tgt)
        if s and 'expects there to be a current isolate' in s:
            tmpl_refs.append(insn)
    print('isolate-check template refs:', len(tmpl_refs),
          'range', hex(min(tmpl_refs)) if tmpl_refs else '-', hex(max(tmpl_refs)) if tmpl_refs else '-')

    api_zone = (min(tmpl_refs) - 0x6000, max(tmpl_refs) + 0x6000)

    # 名字字符串出现位置（rodata）
    name_strs = {}
    for m in re.finditer(rb'Dart_[A-Za-z0-9_]{2,40}\x00', e.data[:0x434800]):
        name_strs.setdefault(m.group()[:-1].decode(), []).append(e.off_to_va(m.start()))

    # 真值（仅验证）
    prof = json.load(open(PROF, encoding='utf-8'))
    api = {k: int(v, 16) for k, v in prof['vm_api_offsets'].items()}

    ok, fail = [], []
    for name, gt in sorted(api.items()):
        key = name  # profile key 已含 Dart_ 前缀
        refs = [insn for insn, tgt in pairs
                if api_zone[0] <= insn <= api_zone[1]
                and tgt in name_strs.get(key, [])]
        if not refs:
            fail.append((name, hex(gt), 'no refs'))
            continue
        mn = min(refs)
        seg = exec_segs[1] if len(exec_segs) > 1 else exec_segs[0]
        for s in exec_segs:
            if s[0] <= mn < s[0] + s[3]:
                seg = s
                break
        entry = find_func_start(e, mn, seg)
        verdict = 'PASS' if entry is not None and abs(entry - gt) <= 0x20 else 'OFF'
        (ok if verdict == 'PASS' else fail).append(
            (name, hex(entry) if entry else '?', hex(gt), 'min-ref ' + hex(mn)))

    print(f'\nentry-recovery: PASS {len(ok)}/{len(api)}')
    for x in ok: print('  PASS', x)
    for x in fail: print('  FAIL', x)

if __name__ == '__main__':
    main()
