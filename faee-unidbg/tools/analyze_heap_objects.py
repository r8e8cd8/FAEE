#!/usr/bin/env python3
"""分析 HEAP 块里的 Dart 对象结构：cid 分布 + 对象是否连续排列 + 指针字段。

目的：评估"从 snapshot cluster 重建堆对象图"的可行性。
Dart 对象头：低 32 位 = (cid << 12) | size 相关位；这里用仓库的口径 cid = u32 >> 12 & 0xFFFFF。
"""
from __future__ import annotations
import struct
from pathlib import Path
from collections import Counter

ASSET = Path("target/faee-assets/localsend-parseEntry.heap.bin")


def read_utf(f):
    return f.read(struct.unpack(">H", f.read(2))[0]).decode("utf-8", "replace")


def read_asset(path):
    with open(path, "rb") as f:
        f.read(8); struct.unpack(">i", f.read(4))
        vals = struct.unpack(">9q", f.read(72)); heapBase = vals[0]
        read_utf(f); read_utf(f); f.read(272)
        n = struct.unpack(">i", f.read(4))[0]
        blocks = {}
        for _ in range(n):
            addr = struct.unpack(">q", f.read(8))[0]
            ln = struct.unpack(">i", f.read(4))[0]
            blocks[addr] = f.read(ln)
        return heapBase, blocks


def cid_of(b, off):
    if off + 4 > len(b): return None
    return (struct.unpack_from("<I", b, off)[0] >> 12) & 0xFFFFF


def main():
    heapBase, blocks = read_asset(ASSET)
    heap = sorted((a, b) for a, b in blocks.items() if heapBase <= a < heapBase + 0x100000000)

    # 扫描每个 64KB 块内的对象头候选：cid 在合理范围且 8 字节对齐
    cid_hist = Counter()
    obj_count = 0
    sample_objs = []
    # 已知 cid 名称（部分）
    names = {94: "OneByteString", 7: "Function", 57: "Closure", 1: "Instance?",
             0: "FreeListElement/Illegal", 5: "Class", 6: "TypeArguments", 8: "Field"}
    for addr, b in heap:
        # 只在块前 4KB 采样，避免扫描整个 22MB 太慢
        for off in range(0, min(len(b), 0x1000), 8):
            cid = cid_of(b, off)
            if cid is None or cid > 1000: continue
            # 对象头合理性：size 字段（低 12 位编码）不为 0
            low = struct.unpack_from("<I", b, off)[0] & 0xFFF
            if low == 0: continue
            cid_hist[cid] += 1
            obj_count += 1
            if len(sample_objs) < 20 and cid in (94, 57, 7):
                sample_objs.append((addr + off, cid, b[off:off+32].hex(" ")))

    print(f"HEAP 块={len(heap)} 采样对象头候选={obj_count}")
    print("cid 分布 (top 25):")
    for cid, c in cid_hist.most_common(25):
        print(f"  cid={cid:<5} {names.get(cid,''):<16} {c}")
    print("\n关键对象样例:")
    for a, cid, h in sample_objs:
        print(f"  0x{a:x} cid={cid} {h}")

    # 检查 HEAP 是否连续分配：相邻对象头间距
    print("\n第一个 HEAP 块 (0x100000000) 前 256 字节逐 8 字节:")
    first = heap[0][1]
    for off in range(0, 0x100, 8):
        v = struct.unpack_from("<Q", first, off)[0]
        print(f"  +0x{off:03x}: 0x{v:016x} cid={(v>>12)&0xFFFFF}")


if __name__ == "__main__":
    main()
