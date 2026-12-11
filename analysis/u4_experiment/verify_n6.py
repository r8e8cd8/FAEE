from __future__ import annotations

from pathlib import Path as _Path
_ROOT = _Path(__file__).resolve().parents[2]
# N6 跨版本复核：在剥离 SO 上重跑已验证的反推链，与 profile 真值逐项比对。
# 用法: python -I verify_n6.py <剥离libflutter.so> <对应.vm.json>
import sys, re, json, struct
sys.path.insert(0, str(_ROOT / "analysis/u4_experiment"))
from elfmap import ELF
import xref as X

def cstr(e, va):
    off = e.va_to_off(va)
    if off is None:
        return None
    m = re.match(rb'[\x20-\x7e]{4,120}', e.data[off:off+120])
    return m.group().decode() if m else None

def all_pairs(e):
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

def str_xref_fn(e, pairs, text):
    # 字符串唯一 xref -> Dart_Initialize 体内
    for m in re.finditer(re.escape(text.encode()) + rb'\x00', e.data):
        tva = e.off_to_va(m.start())
        if tva is None:
            continue
        hits = []
        for va, memsz, fo, filesz, fl in e.loads:
            data = e.data[fo:fo+filesz]
            hits += X.find_adrp_add_xrefs(data, va, fo, tva)
        if len(hits) == 1:
            return hits[0]
        if hits:
            return min(hits)
    return None

def find_version_cmp(e, ref_va):
    # 版本检查的标准形态（Dart VM 源码 Dart_Initialize）：
    #   ldr wN, [x0]        ; params->version（x0=params，偏移 0）
    #   cmp wN, #imm        ; DART_INITIALIZE_PARAMS_CURRENT_VERSION
    # 只从 xref 点回扫「第一个 cmp」会误判：eBay 3.6.2 在错误分支与版本 cmp 之间
    # 还夹着 `cmp w0, #0`（检查 Dart::Init 返回值），旧实现因此取到 0。
    # 改为识别 ldr/cmp 寄存器配对的精确形态，跨版本稳定。
    off = e.va_to_off(ref_va)
    for k in range(1, 160):
        o = off - 4*k
        w = struct.unpack_from('<I', e.data, o)[0]
        # LDR (unsigned imm) 32-bit: 0xb9400000 | Rt，已隐含 imm12=0 且 Rn=x0
        if (w & 0xFFFFFFE0) == 0xB9400000:
            rt = w & 0x1F
            w2 = struct.unpack_from('<I', e.data, o + 4)[0]
            # CMP (imm) 32-bit: 0x7100001f | imm12<<10 | Rn<<5
            if (w2 & 0xFF00001F) == 0x7100001F and ((w2 >> 5) & 0x1F) == rt:
                return (w2 >> 10) & 0xFFF
    return None

def byte_refs(e, target):
    # adrp(+add)/adrp+ldrb/strb 对 target 的引用
    out = []
    for va, memsz, fo, filesz, fl in e.loads:
        if not (fl & 1):
            continue
        data = e.data[fo:fo+filesz]
        for i in range(0, len(data)-3, 4):
            insn = va + i
            w = struct.unpack_from('<I', data, i)[0]
            if (w & 0x9F000000) != 0x90000000:
                continue
            rd = w & 0x1F
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            base = ((insn >> 12) << 12) + (imm << 12)
            for j in range(1, 8):
                if i + 4*j >= len(data):
                    break
                w2 = struct.unpack_from('<I', data, i+4*j)[0]
                add = X.decode_add_imm(w2)
                if add and add[0] == rd and add[1] == rd:
                    if base + add[2] == target:
                        out.append((insn, 'add'))
                    break
                kind = {0x0E5: 'ldrb', 0x2E5: 'ldr_w', 0x0E4: 'strb', 0x2E4: 'str_w',
                        0x3E5: 'ldr_x', 0x3E4: 'str_x'}.get(w2 >> 22)
                if kind and ((w2 >> 5) & 0x1F) == rd:
                    scale = {'ldr_w': 4, 'str_w': 4, 'ldr_x': 8, 'str_x': 8}.get(kind, 1)
                    if base + ((w2 >> 10) & 0xFFF) * scale == target:
                        out.append((insn, kind))
                    break
    return out

def check_block_chain(e, refs_init):
    # 验证 ldrb initialized_ 后跟 tbz(错误路径),再跟 ldr vm_isolate_
    for insn, kind in refs_init:
        if kind != 'ldrb':
            continue
        off = e.va_to_off(insn)
        w_tbz = struct.unpack_from('<I', e.data, off + 8)[0]
        if (w_tbz >> 25) == 0x36 or (w_tbz >> 25) == 0x37:  # TBZ/TBNZ
            w_ldr = struct.unpack_from('<I', e.data, off + 12)[0]
            w_adrp = struct.unpack_from('<I', e.data, off + 4)[0]
            if (w_ldr >> 22) == 0x3E5:  # ldr x64
                rn = (w_adrp & 0x1F)
                if (w_ldr >> 5) & 0x1F == rn:
                    page = ((insn >> 12) << 12) + (((w_adrp >> 5) & 0x7FFFF) << 12)  # 粗略
                    return insn, hex(((insn >> 21) << 21) & 0)  # 简化: 只报告结构存在
    return None

def main():
    so, prof_path = sys.argv[1], sys.argv[2]
    e = ELF(so)
    prof = json.load(open(prof_path, encoding='utf-8'))
    print('===', prof.get('profile_id'), 'Dart', prof.get('description', '')[:60])
    pairs = all_pairs(e)
    print('adrp+add pairs:', len(pairs))

    results = []

    # 1. Dart_Initialize + params version
    ref = str_xref_fn(e, pairs, 'Dart_Initialize: Invalid Dart_InitializeParams version.')
    gt_init = int(prof['vm_api_offsets']['Dart_Initialize'], 16)
    if ref and gt_init <= ref < gt_init + 0x400:
        v = find_version_cmp(e, ref)
        ok = (v == prof['initialize_params_version'])
        results.append(('params_version', ok, f'cmp #{v} vs profile {prof["initialize_params_version"]}'))
    else:
        results.append(('params_version', False, f'xref {hex(ref) if ref else None} vs gt {hex(gt_init)}'))

    # 2. initialized_ 检查链
    gt_i = int(prof['flags']['initialized_'], 16)
    refs_i = byte_refs(e, gt_i)
    has_chain = any(k == 'ldrb' for _, k in refs_i)
    results.append(('initialized_ refs', len(refs_i) > 0,
                    f'{len(refs_i)} refs ({", ".join(hex(a)+":"+k for a, k in refs_i[:6])})'))

    # 3. vm_isolate_
    gt_v = int(prof['support_offsets']['vm_isolate_'], 16)
    refs_v = byte_refs(e, gt_v)
    results.append(('vm_isolate_ refs', len(refs_v) > 0, f'{len(refs_v)} refs'))

    # 4. Flag 注册表: 找 "precompiled_mode\0" 与 flag 地址的成对引用
    for fname in ('precompiled_mode', 'interpret_irregexp'):
        gt_f = int(prof['flags'][fname], 16)
        refs_f = byte_refs(e, gt_f)
        results.append((f'FLAG_{fname}', len(refs_f) > 0, f'{len(refs_f)} refs'))

    # 5. emutls 主导模式
    gt_ew = int(prof['support_offsets']['emutls_wrapper'], 16)
    cnt = 0
    for va, memsz, fo, filesz, fl in e.loads:
        if not (fl & 1):
            continue
        data = e.data[fo:fo+filesz]
        for i in range(0, len(data)-3, 4):
            w = struct.unpack_from('<I', data, i)[0]
            if (w & 0x9F000000) == 0x10000000:  # adr
                rd = w & 0x1F
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                if va + i + imm == gt_ew:
                    w2 = struct.unpack_from('<I', data, i+4)[0]
                    if (w2 >> 26) == 0x25:  # bl
                        cnt += 1
    results.append(('emutls adr+bl', cnt > 0, f'{cnt} sites'))

    npass = sum(1 for _, ok, _ in results if ok)
    for name, ok, info in results:
        print(f'  [{"PASS" if ok else "FAIL"}] {name}: {info}')
    print(f'=== {npass}/{len(results)} PASS')

if __name__ == '__main__':
    main()
