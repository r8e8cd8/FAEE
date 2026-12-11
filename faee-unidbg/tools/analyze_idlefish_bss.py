#!/usr/bin/env python3
"""闲鱼 2.19.6 决定性诊断：官方 symbolized SO 与 APK stripped SO 的
BSS/数据段布局是否一致。

shifted profile 只平移了 API 代码段（+0x5418），
但 flags/sentinel/support 仍是官方 SO 的 vaddr。
错误 "VM Flags not initialized" 来自 libflutter.so 自身，
说明 patchFlags() 写的 initialized_ 地址对 APK 内 SO 无效。

本脚本：
  1. 解析两个 SO 的 PT_LOAD，比较 vaddr/off/filesz/memsz
  2. 计算 "VM Flags not initialized" 字符串在两个 SO 的 vaddr 及 delta
  3. 检查 profile 里的 flags vaddr 是否落在两个 SO 的 RW 段内
"""
from __future__ import annotations

from pathlib import Path as _Path
_ROOT = _Path(__file__).resolve().parents[2]
import struct, json

PROFILE = str(_ROOT / "flutter-aot-inspector/profiles/idlefish-arm64.vm.json")
SYM_SO = str(_ROOT / "analysis/idlefish_autobuild/symbolized/libflutter.so")
STR_SO = str(_ROOT / "analysis/idlefish/lib/arm64-v8a/libflutter.so")
ERRSTR = b"VM Flags not initialized"


def parse_phdr(d):
    e_phoff = struct.unpack_from("<Q", d, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", d, 0x36)[0]
    e_phnum = struct.unpack_from("<H", d, 0x38)[0]
    segs = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        typ, flags, off, vaddr, paddr, filesz, memsz, align = struct.unpack_from(
            "<IIQQQQQQ", d, o)
        if typ == 1:  # PT_LOAD
            segs.append(dict(off=off, vaddr=vaddr, filesz=filesz,
                             memsz=memsz, flags=flags))
    return segs


def vaddr_of_fileoff(segs, off):
    for s in segs:
        if s["off"] <= off < s["off"] + s["filesz"]:
            return s["vaddr"] + (off - s["off"]), s
    return None, None


def in_seg(segs, va):
    return any(s["vaddr"] <= va < s["vaddr"] + s["memsz"] for s in segs)


def main():
    symd = open(SYM_SO, "rb").read()
    strd = open(STR_SO, "rb").read()
    p = json.load(open(PROFILE, encoding="utf-8"))

    sym_segs = parse_phdr(symd)
    str_segs = parse_phdr(strd)

    print("=" * 74)
    print("PT_LOAD 对比 (symbolized vs stripped)")
    print("=" * 74)
    print(f"{'#':<3} {'sym vaddr':<12} {'str vaddr':<12} {'sym off':<12} "
          f"{'str off':<12} {'sym memsz':<12} {'str memsz':<12} symflg strflg")
    for i in range(max(len(sym_segs), len(str_segs))):
        s = sym_segs[i] if i < len(sym_segs) else None
        t = str_segs[i] if i < len(str_segs) else None
        fmt = lambda seg, k: f"0x{seg[k]:x}" if seg else "-"
        sf = f"0x{s['flags']:x}" if s else "-"
        tf = f"0x{t['flags']:x}" if t else "-"
        print(f"{i:<3} {fmt(s,'vaddr'):<12} {fmt(t,'vaddr'):<12} "
              f"{fmt(s,'off'):<12} {fmt(t,'off'):<12} "
              f"{fmt(s,'memsz'):<12} {fmt(t,'memsz'):<12} {sf:<6} {tf}")

    print()
    print("=" * 74)
    print("错误串 'VM Flags not initialized' vaddr 及 delta")
    print("=" * 74)
    vas = {}
    for label, d, segs in (("symbolized", symd, sym_segs), ("stripped", strd, str_segs)):
        off = d.find(ERRSTR)
        va, seg = vaddr_of_fileoff(segs, off)
        vas[label] = va
        print(f"{label:<12} fileoff=0x{off:x} vaddr=0x{va:x} "
              f"seg=0x{seg['vaddr']:x}..0x{seg['vaddr']+seg['memsz']:x}")
    print(f"错误串 vaddr delta (stripped - symbolized) = "
          f"0x{vas['stripped'] - vas['symbolized']:x}")

    print()
    print("=" * 74)
    print("profile 数据符号 vaddr 在两个 SO 的落点落点")
    print("=" * 74)
    groups = {
        "flags": p["flags"],
        "sentinels": p["sentinels"],
        "support": p["support_offsets"],
    }
    for gname, gd in groups.items():
        for k, v in gd.items():
            va = int(v, 16)
            if va == 0:
                continue
            print(f"{gname+'.'+k:<34} 0x{va:<10x} "
                  f"sym={str(in_seg(sym_segs, va)):<5} str={str(in_seg(str_segs, va)):<5}")

    print()
    print("=" * 74)
    print("关键判断：代码段 delta vs 数据段 delta")
    print("=" * 74)
    # Dart_Initialize: profile 0x818a90, shifted 实测 0x81dea8
    code_delta = 0x81dea8 - int(p["vm_api_offsets"]["Dart_Initialize"], 16)
    print(f"代码段实测 delta = 0x{code_delta:x}")
    print(f"错误串 vaddr delta = 0x{vas['stripped'] - vas['symbolized']:x}")
    print("若两者不等 -> 两个 SO 不是同一二进制的统一平移，数据符号不能套代码 delta")


if __name__ == "__main__":
    main()
