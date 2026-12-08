#!/usr/bin/env python3
"""在 libapp.so / libflutter.so 全文里搜索资产 HEAP 块的特征字节。

若某 HEAP 块的内容（或其大片段）能在 SO 文件中找到，说明该区域是
"直接映射/ROData"，可静态从 SO 拷贝；找不到则只能靠反序列化重建。
"""
from __future__ import annotations
import struct
from pathlib import Path

ASSET = Path("target/faee-assets/localsend-parseEntry.heap.bin")
SO_FILES = [Path("../extract/elf/libapp.so"), Path("../extract/elf/libflutter.so")]


def read_utf(f):
    n = struct.unpack(">H", f.read(2))[0]
    return f.read(n).decode("utf-8", "replace")


def read_asset(path):
    with open(path, "rb") as f:
        f.read(8); struct.unpack(">i", f.read(4))
        vals = struct.unpack(">9q", f.read(72))
        heapBase = vals[0]
        read_utf(f); read_utf(f); f.read(272)
        n = struct.unpack(">i", f.read(4))[0]
        blocks = {}
        for _ in range(n):
            addr = struct.unpack(">q", f.read(8))[0]
            ln = struct.unpack(">i", f.read(4))[0]
            blocks[addr] = f.read(ln)
        return heapBase, blocks


def main():
    heapBase, blocks = read_asset(ASSET)
    heap = sorted((a,b) for a,b in blocks.items() if heapBase <= a < heapBase + 0x100000000)
    print(f"HEAP 块数={len(heap)} heapBase=0x{heapBase:x}")

    sos = {p.name: p.read_bytes() for p in SO_FILES}
    for n, blob in sos.items():
        print(f"  SO {n} size={len(blob)}")

    # 对每个 HEAP 块，取首 24 字节（跳过全零/全 c5 模式）在 SO 全文搜索
    NEEDLE = 24
    hits_total = 0
    checked = 0
    samples = []
    for addr, b in heap:
        needle = b[:NEEDLE]
        if len(set(needle)) <= 2:  # 跳过低熵模式
            continue
        checked += 1
        found = []
        for name, blob in sos.items():
            pos = blob.find(needle)
            if pos >= 0:
                found.append(f"{name}@0x{pos:x}")
        if found:
            hits_total += 1
            if len(samples) < 15:
                samples.append((addr, found))

    print(f"\n高熵 HEAP 块={checked}，首24字节能在 SO 全文找到的={hits_total}")
    for addr, found in samples:
        print(f"  HEAP 0x{addr:x} -> {', '.join(found)}")

    # 反过来：看资产 HEAP 首块开头到底是什么（对象头）
    print("\n前 3 个 HEAP 块的开头 32 字节:")
    for addr, b in heap[:3]:
        print(f"  0x{addr:x}: {b[:32].hex(' ')}")


if __name__ == "__main__":
    main()
