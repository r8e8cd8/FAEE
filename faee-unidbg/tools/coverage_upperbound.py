#!/usr/bin/env python3
"""硬上界实验：HEAP 里有多少字节内容能从 SO 静态取得？

方法：把 HEAP 每个 64KB 块切成 32 字节窗口，过滤掉低熵（全零/重复字节，
这类可由规则生成），剩下的"高熵窗口"去 libapp.so 全文做精确匹配。
匹配上的 = 可从 SO 静态取得（ROData/序列化原始数据）；
匹配不上的 = Deserializer 计算/重排出来的（必须实现反序列化）。

给出硬上界：可静态取得比例 <= 匹配窗口数 / 高熵窗口数。
"""
from __future__ import annotations
import struct
from pathlib import Path

ASSET = Path("target/faee-assets/localsend-parseEntry.heap.bin")
LIBAPP = Path("../extract/elf/libapp.so")
FLUTTER = Path("../extract/elf/libflutter.so")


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


def is_low_entropy(w):
    # 全零 / 单一重复字节 / 少于 4 种不同字节 → 视为规则可生成
    return len(set(w)) < 4


def main():
    heapBase, blocks = read_asset(ASSET)
    app = LIBAPP.read_bytes()
    flt = FLUTTER.read_bytes()
    heap = [(a, b) for a, b in blocks.items() if heapBase <= a < heapBase + 0x100000000]
    print(f"HEAP 块={len(heap)}")

    W = 32
    # 建 SO 全文的 W 字节窗口集合（只需存在性）
    so_set = set()
    for blob in (app, flt):
        for i in range(0, len(blob) - W + 1, W):  # 对齐采样，减少内存
            so_set.add(blob[i:i+W])
    print(f"SO 窗口集合(对齐采样)={len(so_set)}")

    hi = 0
    hit = 0
    hit_bytes = 0
    hi_bytes = 0
    examples_hit = []
    for addr, b in heap:
        for i in range(0, len(b) - W + 1, W):
            w = b[i:i+W]
            if is_low_entropy(w):
                continue
            hi += 1
            hi_bytes += W
            if w in so_set:
                hit += 1
                hit_bytes += W
                if len(examples_hit) < 5:
                    examples_hit.append((addr + i, w[:24].hex(" ")))

    print(f"\n高熵窗口={hi} ({hi_bytes/1048576:.1f}MB)")
    print(f"能在 SO 精确找到={hit} ({hit_bytes/1048576:.1f}MB) = {hit/hi*100:.1f}%")
    print(f"**硬上界：可静态取得 <= {hit/hi*100:.1f}% 的高熵 HEAP 内容**")
    print("命中样例:")
    for a, h in examples_hit:
        print(f"  0x{a:x}: {h}")


if __name__ == "__main__":
    main()
