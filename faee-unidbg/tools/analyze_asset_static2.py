#!/usr/bin/env python3
"""精细分析：判断资产内存块能否由 SO snapshot 静态搬迁生成。

实验：
 A. FLUTTER 命中的 off=0xaf093 到底是什么字节（排除假阳性）
 B. HEAP 块窗口匹配率直方图（是"整体搬迁+少量指针差"还是"完全无关"）
 C. THR 块不匹配窗口样例（看差异是否是指针修正）
 D. 直接字节对齐：iso snapshot data 里是否存在某 HEAP 块的"近似完整拷贝"
"""
from __future__ import annotations
import struct, json
from pathlib import Path
from collections import Counter

ASSET = Path("target/faee-assets/localsend-parseEntry.heap.bin")
LIBAPP = Path("../extract/elf/libapp.so")
VMJSON = Path("../flutter-aot-inspector/profiles/localsend-arm64.vm.json")


def read_utf(f):
    n = struct.unpack(">H", f.read(2))[0]
    return f.read(n).decode("utf-8", "replace")


def read_asset(path):
    with open(path, "rb") as f:
        assert f.read(8) == b"FAEEHAP1"
        struct.unpack(">i", f.read(4))[0]
        vals = struct.unpack(">9q", f.read(72))
        names = ["heapBase","appBase","flutterBase","thr","dataAddr","baselineLen","entry","ret","aotInsns"]
        meta = dict(zip(names, vals))
        read_utf(f); read_utf(f)
        f.read(272)  # regs
        n = struct.unpack(">i", f.read(4))[0]
        blocks = {}
        for _ in range(n):
            addr = struct.unpack(">q", f.read(8))[0]
            ln = struct.unpack(">i", f.read(4))[0]
            blocks[addr] = f.read(ln)
        return meta, blocks


def category(addr, heapBase):
    if heapBase <= addr < heapBase + 0x100000000: return "HEAP"
    if 0x13c00000 <= addr < 0x100000000: return "RUNTIME"
    if 0x12e00000 <= addr < 0x12f00000: return "THR"
    if 0x12000000 <= addr < 0x14000000: return "FLUTTER"
    if 0xe0000000 <= addr < 0xf0000000: return "STACK"
    return "OTHER"


def main():
    meta, blocks = read_asset(ASSET)
    app = LIBAPP.read_bytes()
    cfg = json.loads(VMJSON.read_text(encoding="utf-8"))
    snap = cfg["snapshot_symbols"]
    iso_off = int(snap["_kDartIsolateSnapshotData"], 16)
    iso_instr = int(snap["_kDartIsolateSnapshotInstructions"], 16)
    vm_off = int(snap["_kDartVmSnapshotData"], 16)
    vm_instr = int(snap["_kDartVmSnapshotInstructions"], 16)
    iso = app[iso_off:iso_instr]
    vm = app[vm_off:vm_instr]

    print("=== A. FLUTTER 命中偏移 0xaf093 的真实内容 ===")
    print("  snapshot[0xaf093:0xaf0d3] =", iso[0xaf093:0xaf0d3].hex(" "))
    uniq = len(set(iso[i:i+16] for i in range(0xaf000, 0xb0000, 16)))
    print(f"  iso[0xaf000,0xb0000) 内 16字节窗口唯一数={uniq} / 块数={(0xb0000-0xaf000)//16}")

    # 全局最常见 16 字节窗口
    cnt = Counter(iso[i:i+16] for i in range(0, len(iso)-16, 16))
    print("  snapshot 内最常见的 16 字节窗口:")
    for pat, c in cnt.most_common(3):
        print(f"    x{pat.hex(' ')} 出现 {c} 次")

    # 建立索引：16字节窗口 -> 所有偏移（只取前2个）
    K = 16
    idx = {}
    for i in range(0, len(iso)-K+1):
        k = iso[i:i+K]
        if k not in idx: idx[k] = [i]
        elif len(idx[k]) < 2: idx[k].append(i)

    print("\n=== B. HEAP 块窗口匹配率直方图 ===")
    hist = Counter()
    for addr, b in blocks.items():
        if category(addr, meta["heapBase"]) != "HEAP": continue
        win = [b[i:i+K] for i in range(0, len(b)-K+1, K)]
        hit = sum(1 for w in win if w in idx)
        rate = hit / len(win)
        hist[round(rate, 1)] += 1
    for rate in sorted(hist, reverse=True):
        print(f"  匹配率 {rate*100:>5.1f}% -> {hist[rate]} 个 HEAP 块")

    print("\n=== C. THR 块不匹配窗口样例（前3块）===")
    shown = 0
    for addr, b in sorted(blocks.items()):
        if category(addr, meta["heapBase"]) != "THR": continue
        for i in range(0, len(b)-K+1, K):
            w = b[i:i+K]
            if w not in idx:
                print(f"  THR 0x{addr:x}+0x{i:x}: {w.hex(' ')}")
                shown += 1
                if shown >= 8: break
        if shown >= 8: break

    print("\n=== D. HEAP 块在 iso snapshot 内是否有近似完整拷贝（取最大块）===")
    heap_blocks = [(a,b) for a,b in blocks.items() if category(a, meta["heapBase"]) == "HEAP"]
    heap_blocks.sort(key=lambda x: -len(x[1]))
    for addr, b in heap_blocks[:3]:
        # 用块首 32 字节去 iso 里全匹配
        needle = b[:32]
        offs = [i for i in range(len(iso)-32) if iso[i:i+32] == needle]
        print(f"  HEAP 0x{addr:x} len={len(b)} 首32字节在 iso 中精确出现 {len(offs)} 次: {offs[:3]}")


if __name__ == "__main__":
    main()
