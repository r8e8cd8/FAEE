#!/usr/bin/env python3
"""解剖 FAEEHAP1 资产：量化每个内存块的"可静态生成性"。

分类维度：
  1. 块地址类别（HEAP/RUNTIME/FLUTTER/THR/STACK）
  2. 块内容是否精确出现在 libapp.so 的 snapshot data 段（=> 可从 SO 静态搬运）
  3. 块内容是否出现在 libflutter.so（=> BSS 重定位可填）
  4. 若都不匹配，看是否是"含压缩指针的结构"（大量 4 字节值落在 heapBase 区间）

只读，不改任何资产/代码。
"""
from __future__ import annotations
import struct, sys, json, hashlib
from pathlib import Path

ASSET = Path("target/faee-assets/localsend-parseEntry.heap.bin")
LIBAPP = Path("../extract/elf/libapp.so")
FLUTTER = Path("../extract/elf/libflutter.so")
VMJSON = Path("../flutter-aot-inspector/profiles/localsend-arm64.vm.json")

MAGIC = b"FAEEHAP1"


def read_asset(path):
    with open(path, "rb") as f:
        assert f.read(8) == MAGIC
        ver = struct.unpack(">i", f.read(4))[0]
        vals = struct.unpack(">9q", f.read(72))
        names = ["heapBase","appBase","flutterBase","thr","dataAddr","baselineLen","entry","ret","aotInsns"]
        meta = dict(zip(names, vals))
        appSha = f.read(2)  # placeholder, real readUTF below
        f.seek(f.tell() - 2)

        def read_utf(f):
            n = struct.unpack(">H", f.read(2))[0]
            return f.read(n).decode("utf-8", "replace")
        meta["appSha"] = read_utf(f)
        meta["flutterSha"] = read_utf(f)
        regs = struct.unpack(">34q", f.read(272))
        n = struct.unpack(">i", f.read(4))[0]
        blocks = {}
        for _ in range(n):
            addr = struct.unpack(">q", f.read(8))[0]
            ln = struct.unpack(">i", f.read(4))[0]
            blocks[addr] = f.read(ln)
        return ver, meta, regs, blocks


def category(addr, heapBase):
    if heapBase <= addr < heapBase + 0x100000000: return "HEAP"
    if 0x13c00000 <= addr < 0x100000000: return "RUNTIME"
    if 0x12e00000 <= addr < 0x12f00000: return "THR"
    if 0x12000000 <= addr < 0x14000000: return "FLUTTER"
    if 0xe0000000 <= addr < 0xf0000000: return "STACK"
    return "OTHER"


def build_index(blob, k=16):
    """建立所有 k 字节窗口 -> 首次偏移的索引（用于判断块内片段是否来自 SO）。"""
    idx = {}
    for i in range(0, len(blob) - k + 1):
        key = blob[i:i+k]
        if key not in idx:
            idx[key] = i
    return idx


def main():
    if not ASSET.exists():
        print("资产不存在:", ASSET); return
    ver, meta, regs, blocks = read_asset(ASSET)
    print(f"资产版本={ver} 块数={len(blocks)} heapBase=0x{meta['heapBase']:x} "
          f"appBase=0x{meta['appBase']:x} flutterBase=0x{meta['flutterBase']:x}")
    print(f"总非零字节={sum(len(b) for b in blocks.values())/1048576:.1f} MB")

    app = LIBAPP.read_bytes()
    flt = FLUTTER.read_bytes()
    cfg = json.loads(VMJSON.read_text(encoding="utf-8"))
    snap = cfg["snapshot_symbols"]
    iso_data_off = int(snap["_kDartIsolateSnapshotData"], 16)
    vm_data_off = int(snap["_kDartVmSnapshotData"], 16)

    # snapshot data 段：从 iso_data_off 到 iso_instr_off（VM data 紧邻其后，实际 iso data 段大小需推断）
    iso_instr_off = int(snap["_kDartIsolateSnapshotInstructions"], 16)
    vm_instr_off = int(snap["_kDartVmSnapshotInstructions"], 16)
    iso_data = app[iso_data_off:iso_instr_off]
    vm_data = app[vm_data_off:vm_instr_off]
    print(f"libapp={len(app)} iso_data=[0x{iso_data_off:x},0x{iso_instr_off:x}) len={len(iso_data)} "
          f"vm_data len={len(vm_data)}")

    # 为效率，只索引 iso+vm data 的前若干 MB，k=16
    snappy = iso_data + vm_data
    print("建立 snapshot data 16字节索引...")
    snap_idx = build_index(snappy, 16)
    print(f"  snapshot 索引条目={len(snap_idx)}")

    K = 16
    stat = {}   # cat -> [total, matched, bytes_total, bytes_matched]
    for c in ["HEAP","RUNTIME","FLUTTER","THR","STACK","OTHER"]:
        stat[c] = [0,0,0,0]

    compressed_ptr_hits = 0
    heapBase = meta["heapBase"]
    sample_matches = []

    for addr, b in blocks.items():
        c = category(addr, heapBase)
        s = stat[c]
        s[0] += 1
        s[2] += len(b)
        # 在块内按 16 字节窗口检查是否出现在 snapshot data
        hit_windows = 0
        total_windows = 0
        first_hit = -1
        for i in range(0, len(b) - K + 1, K):  # 抽样：每 16 字节取一个窗口
            key = b[i:i+K]
            total_windows += 1
            if key in snap_idx:
                hit_windows += 1
                if first_hit < 0:
                    first_hit = snap_idx[key]
        matched = total_windows > 0 and hit_windows / total_windows > 0.5
        if matched:
            s[1] += 1
            s[3] += len(b)
            if len(sample_matches) < 12:
                sample_matches.append((c, addr, hit_windows, total_windows, first_hit))

    print("\n=== 块内容 vs snapshot data 匹配统计（16字节窗口抽样）===")
    print(f"{'类别':<10}{'块数':>6}{'匹配块':>8}{'匹配率':>9}{'字节MB':>9}{'匹配MB':>9}")
    for c, s in stat.items():
        if s[0] == 0: continue
        print(f"{c:<10}{s[0]:>6}{s[1]:>8}{s[1]/s[0]*100:>8.1f}%{s[2]/1048576:>9.1f}{s[3]/1048576:>9.1f}")
    print("\n匹配样例 (类别, 地址, 命中窗口, 总窗口, snapshot内偏移):")
    for m in sample_matches:
        print(f"  {m[0]:<9} 0x{m[1]:<12x} {m[2]:>4}/{m[3]:<4} off=0x{m[4]:x}")


if __name__ == "__main__":
    main()
