#!/usr/bin/env python3
"""验证闲鱼 profile 偏移是否可用"单一平移量"从 symbolized SO 映射到 APK stripped SO。

方法：
  1. 解析 symbolized SO 的 .symtab，取 32 个 Dart_ API 的 vaddr + 函数体前 16 字节
  2. 在 APK stripped SO 全文搜这 16 字节，定位真实 vaddr
  3. 计算 delta = stripped_vaddr - profile_vaddr，看是否全部一致
若 32 个 delta 一致 -> 可用单一平移量自动重定位 profile（通用修复）。
"""
from __future__ import annotations
import struct, json, sys

SYM_SO = "../analysis/idlefish_autobuild/symbolized/libflutter.so"
STR_SO = "../analysis/idlefish/lib/arm64-v8a/libflutter.so"
PROFILE = "../flutter-aot-inspector/profiles/idlefish-arm64.vm.json"


def parse_sections(d):
    e_shoff = struct.unpack_from("<Q", d, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", d, 0x3a)[0]
    e_shnum = struct.unpack_from("<H", d, 0x3c)[0]
    e_shstrndx = struct.unpack_from("<H", d, 0x3e)[0]
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(
            "<IIQQQQIIQQ", d, o)
        secs.append(dict(name=name, typ=typ, addr=addr, off=off, size=size,
                         link=link, entsize=entsize))
    shstr = secs[e_shstrndx]
    strtab = d[shstr["off"]:shstr["off"] + shstr["size"]]
    for s in secs:
        e = strtab.find(b"\0", s["name"])
        s["sname"] = strtab[s["name"]:e].decode("utf8", "replace")
    return secs


def vaddr_delta(d, file_off):
    """给定文件偏移，返回所在 PT_LOAD 的 vaddr - off。"""
    e_phoff = struct.unpack_from("<Q", d, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", d, 0x36)[0]
    e_phnum = struct.unpack_from("<H", d, 0x38)[0]
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        typ, flags, off, vaddr, paddr, filesz, memsz, align = struct.unpack_from(
            "<IIQQQQQQ", d, o)
        if typ == 1 and filesz > 0 and off <= file_off < off + filesz:
            return vaddr - off
    return None


def get_symbols(d):
    """从 .symtab（优先）取 Dart_ 函数的 name->vaddr/file_off。"""
    secs = parse_sections(d)
    symtab = next((s for s in secs if s["sname"] == ".symtab"), None)
    strtab_sec = None
    if symtab:
        strtab_sec = secs[symtab["link"]]
    elif any(s["sname"] == ".dynsym" for s in secs):
        symtab = next(s for s in secs if s["sname"] == ".dynsym")
        strtab_sec = secs[symtab["link"]]
    out = {}
    if not symtab or not strtab_sec:
        return out
    symdata = d[symtab["off"]:symtab["off"] + symtab["size"]]
    strs = d[strtab_sec["off"]:strtab_sec["off"] + strtab_sec["size"]]
    esz = symtab["entsize"] or 24
    for i in range(len(symdata) // esz):
        o = i * esz
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", symdata, o)
        if st_value == 0 or st_shndx == 0:
            continue
        e = strs.find(b"\0", st_name)
        nm = strs[st_name:e].decode("utf8", "replace")
        if nm.startswith("Dart_") and nm not in out:
            # 找该 vaddr 对应的文件偏移
            file_off = None
            for s in secs:
                if s["typ"] in (1, 4) and s["addr"] <= st_value < s["addr"] + s["size"]:
                    file_off = s["off"] + (st_value - s["addr"])
                    break
            out[nm] = (st_value, file_off)
    return out


def main():
    prof = json.load(open(PROFILE, encoding="utf-8"))
    api = {k: int(v, 16) if isinstance(v, str) else v
           for k, v in prof["vm_api_offsets"].items()}

    symd = open(SYM_SO, "rb").read()
    strd = open(STR_SO, "rb").read()
    syms = get_symbols(symd)
    print(f"[shift] symbolized SO Dart_ 符号数: {len(syms)}")
    print(f"[shift] profile API 数: {len(api)}")

    deltas = {}
    totals = 0
    matched = 0
    for name, prof_va in api.items():
        totals += 1
        info = syms.get(name)
        if not info or info[1] is None:
            print(f"[shift] {name}: symbolized SO 无符号/file_off，跳过")
            continue
        sym_va, sym_off = info
        fp = symd[sym_off:sym_off + 16]
        if len(fp) < 16 or fp.count(0) > 12:
            print(f"[shift] {name}: 指纹低熵/不可用，跳过")
            continue
        # 在 stripped SO 全文搜 16 字节
        pos = []
        start = 0
        while True:
            i = strd.find(fp, start)
            if i < 0:
                break
            pos.append(i)
            start = i + 1
            if len(pos) > 5:
                break
        if len(pos) != 1:
            print(f"[shift] {name}: 指纹命中 {len(pos)} 次（期望1），跳过 "
                  f"fp={fp.hex()}")
            continue
        vd = vaddr_delta(strd, pos[0])
        if vd is None:
            print(f"[shift] {name}: 无法定位 PT_LOAD，跳过")
            continue
        real_va = pos[0] + vd
        delta = real_va - prof_va
        deltas[name] = delta
        matched += 1
        print(f"[shift] {name:32s} profile=0x{prof_va:x} real=0x{real_va:x} "
              f"delta=0x{delta:x}")

    print(f"\n[shift] 成功定位 {matched}/{totals}")
    if deltas:
        from collections import Counter
        c = Counter(deltas.values())
        print("[shift] delta 分布:")
        for dv, n in c.most_common():
            print(f"  delta=0x{dv:x}: {n} 个")
        top, n = c.most_common(1)[0]
        if n == len(deltas) and len(deltas) >= 5:
            print(f"\n[shift] ✅ 单一平移量成立：全部 {n} 个 API delta=0x{top:x}")
            print(f"[shift]    新偏移 = profile 偏移 + 0x{top:x}")
        else:
            print(f"\n[shift] ❌ 非单一平移量，无法用统一 delta 修复")


if __name__ == "__main__":
    main()
