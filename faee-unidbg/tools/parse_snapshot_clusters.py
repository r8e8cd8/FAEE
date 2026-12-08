#!/usr/bin/env python3
"""第一步：解析 Dart AOT snapshot header + cluster 目录，评估反序列化工程量。

Dart clustered snapshot 布局（参考 clustered_snapshot.cc / datastream.h）：
  SnapshotHeader:
    magic u32 (0xf5f5dcdc)
    size (LEB128)
    hash (kHashLen=32 bytes)
    version string (cstring)
    ...
  ClusterInfo:
    num_clusters (LEB128)
    每个 cluster: tag (LEB128) + count (LEB128)
"""
from __future__ import annotations
import struct
from pathlib import Path

LIBAPP = Path("../extract/elf/libapp.so")
ISO_OFF = 0x4b40
ISO_INSTR = 0x6b6a40


def read_uleb(buf, pos):
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]; pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("ULEB 越界")


def main():
    app = LIBAPP.read_bytes()
    iso = app[ISO_OFF:ISO_INSTR]
    print(f"ISO data len=0x{len(iso):x} ({len(iso)} bytes)")

    # SnapshotHeader
    magic = struct.unpack_from("<I", iso, 0)[0]
    print(f"magic=0x{magic:08x}")
    size, pos = read_uleb(iso, 4)
    print(f"size(LEB)=0x{size:x} ({size}) @pos={pos}")
    # hash: 32 bytes
    h = iso[pos:pos+32]
    print(f"hash={h.hex()} @pos={pos}")
    pos += 32
    # version string: cstring
    end = iso.find(b"\x00", pos)
    ver = iso[pos:end].decode("utf-8", "replace")
    print(f"version string ({end-pos} bytes): {ver[:120]}")
    pos = end + 1
    print(f"after header pos=0x{pos:x}")

    # 打印 header 后 128 字节
    print("header 后 128 字节:", iso[pos:pos+128].hex(" "))
    # 尝试解析为 cluster count + (tag,count)*
    try:
        ncluster, p = read_uleb(iso, pos)
        print(f"\n尝试 cluster count = {ncluster} @0x{p:x}")
        if 0 < ncluster < 500:
            total_obj = 0
            for i in range(ncluster):
                tag, p = read_uleb(iso, p)
                cnt, p = read_uleb(iso, p)
                total_obj += cnt
                if i < 40:
                    print(f"  cluster[{i}] tag={tag} count={cnt}")
            print(f"  共 {ncluster} cluster, {total_obj} 对象, 解析到 0x{p:x}")
    except Exception as e:
        print("cluster 解析失败:", e)


if __name__ == "__main__":
    main()
