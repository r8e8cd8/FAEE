#!/usr/bin/env python3
"""E26 —— 真机 PP 指向的堆对象引用图:离线回放 + 真实机器码验证。

E25 证明 PP/dispatch/THR 三张表本体已经真实;但 PP 槽里的大量 tagged
指针指向的真实 Dart 堆对象还没有进入沙箱。E26 读取 faee_probe e26graph
stage 抓到的对象图,按真机地址写回 Unicorn,使 PP getter 返回的不再只是
一个孤立 tagged 值,而是能解析到真实对象体。

产物:
  e26_objects.bin  每条 = 40B 定长头 + size 字节对象原始内存
  e26_index.tsv    人读索引
  e26_meta.txt     对象图元信息

验证:
  1) 对象图解析完整,记录数/总字节与 meta 一致。
  2) 所有对象按真机 untag 地址写入 Unicorn,逐字节一致。
  3) PP 中落在 heap 范围内的 tagged 槽全部能解析到已 dump 的对象。
  4) 4 个真实 PP getter 读出的 tagged 指针能解析到对象图里的真实对象。
  5) 3 个真实 dispatch 表项仍能命中(确认对象图回放没有破坏 E25 表快照)。

用法:
    py -3.12 unicorn_poc/e26_graph_replay.py analysis/billd/lib/arm64-v8a/libapp.so \
        --snap unicorn_poc/e26_out --out unicorn_poc/e26_out/e26_report.json
"""
from __future__ import annotations
import argparse
import collections
import datetime
import hashlib
import json
import os
import struct
import sys

from unicorn import UcError, UC_HOOK_CODE

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, Logger
from e25_snapshot import (PP_GETTERS, DISPATCH_ENTRY, CID_BIAS, PARK, STACK,
                          REG, align_page, load_native, map_at, parse_meta)

REC_FMT = "<QIIIIQQ"
REC_SIZE = struct.calcsize(REC_FMT)   # 40 bytes
HEAP_SPAN = 0x100000000


def parse_meta_e26(path):
    out = {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k] = v
    def hx(k): return int(out[k], 16) if k in out else None
    def num(k): return int(out[k]) if k in out else None
    return dict(
        schema=out.get("schema"),
        bias_app=hx("bias_app"), heap_base=hx("heap_base"),
        pp_base=hx("pp_base"), thr_base=hx("thr_base"),
        pp_slots=num("pp_slots"), pp_tagged_slots=num("pp_tagged_slots"),
        candidate_objects=num("candidate_objects"),
        objects_dumped=num("objects_dumped"), bytes_total=num("bytes_total"),
        string_inferred=num("string_inferred"),
        fallback_window=num("fallback_window"), max_end=hx("max_end"),
    )


def parse_objects(path):
    data = open(path, "rb").read()
    off = 0
    records = {}
    order = []
    while off + REC_SIZE <= len(data):
        addr, cid, size_tag, size, flags, stored_off, reserved = struct.unpack_from(
            REC_FMT, data, off)
        body = data[off + REC_SIZE: off + REC_SIZE + size]
        if len(body) != size:
            raise ValueError("对象体截断 addr=0x%x" % addr)
        rec = dict(addr=addr, cid=cid, size_tag=size_tag, size=size,
                   flags=flags, stored_off=stored_off, reserved=reserved,
                   data=body, header_off=off)
        if addr in records:
            raise ValueError("重复对象地址 0x%x" % addr)
        records[addr] = rec
        order.append(rec)
        off += REC_SIZE + size
    return records, order, off, len(data)


def decode_string(rec):
    """只对 cid 94/95 做字符串还原;其余对象保留原始字节视图。"""
    if rec["cid"] not in (94, 95) or len(rec["data"]) < 8:
        return None
    raw = rec["data"]
    header = struct.unpack_from("<I", raw, 0)[0]
    cid = (header >> 12) & 0xFFFFF
    smi = struct.unpack_from("<i", raw, 8)[0]
    length = smi >> 1
    nbytes = length if cid == 94 else length * 2
    body = raw[16:16 + nbytes]
    try:
        return body.decode("ascii" if cid == 94 else "utf-16-le")
    except UnicodeDecodeError:
        return None


def main():
    ap = argparse.ArgumentParser(description="E26 PP 堆对象引用图离线回放")
    ap.add_argument("libapp")
    ap.add_argument("--snap", default="unicorn_poc/e26_out")
    ap.add_argument("--out", default="unicorn_poc/e26_out/e26_report.json")
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    log = Logger(os.path.join(os.path.dirname(args.out), "e26_replay.log"))

    meta = parse_meta(os.path.join(args.snap, "e25_meta.txt"))
    gmeta = parse_meta_e26(os.path.join(args.snap, "e26_meta.txt"))
    pp = open(os.path.join(args.snap, "e25_pp.bin"), "rb").read()
    disp = open(os.path.join(args.snap, "e25_dispatch.bin"), "rb").read()
    thr = open(os.path.join(args.snap, "e25_thr.bin"), "rb").read()
    records, order, parsed_end, file_len = parse_objects(
        os.path.join(args.snap, "e26_objects.bin"))
    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)

    log("E26 —— PP 堆对象引用图离线回放 (同地址)")
    log("libapp sha256=%s" % sha)
    log("e25: bias_app=0x%x PP=0x%x DISP=0x%x THR=0x%x" % (
        meta["bias_app"], meta["x27_untag"], meta["x21_untag"], meta["x26_untag"]))
    log("e26: heap_base=0x%x objects=%d bytes=%d max_end=0x%x" % (
        gmeta["heap_base"], gmeta["objects_dumped"], gmeta["bytes_total"],
        gmeta["max_end"]))

    checks = {}
    checks["e26_schema"] = gmeta["schema"] == "e26.objectgraph/v1"
    checks["meta_consistent"] = (
        meta["bias_app"] == gmeta["bias_app"] and
        meta["heap_base"] == gmeta["heap_base"] and
        meta["x27_untag"] == gmeta["pp_base"] and
        meta["x26_untag"] == gmeta["thr_base"])
    checks["objects_parse"] = (
        parsed_end == file_len and
        len(order) == gmeta["objects_dumped"] and
        sum(r["size"] for r in order) == gmeta["bytes_total"] and
        all(r["stored_off"] == r["header_off"] for r in order))

    # --- 建 Unicorn 现场:同地址加载 libapp + 一次性映射整段 heap ---
    uc, segs = load_native(elf, meta["bias_app"], log)
    map_at(uc, align_page(STACK) - 0x10000, 0x20000, log, "STACK")
    map_at(uc, align_page(PARK), 0x1000, log, "PARK")
    hb = gmeta["heap_base"]
    heap_size = gmeta["max_end"] - hb
    map_at(uc, hb, heap_size, log, "HEAP")
    map_at(uc, meta["x21_untag"], len(disp), log, "DISPATCH")
    map_at(uc, meta["x26_untag"], len(thr), log, "THR")

    uc.mem_write(meta["x27_untag"], pp)
    uc.mem_write(meta["x21_untag"], disp)
    uc.mem_write(meta["x26_untag"], thr)
    for rec in order:
        uc.mem_write(rec["addr"], rec["data"])

    checks["object_bytes_match"] = all(
        bytes(uc.mem_read(r["addr"], r["size"])) == r["data"] for r in order)

    # PP 中落在 heap 范围内的 tagged 槽是否都能解析到对象图
    vals = struct.unpack("<%dQ" % (len(pp) // 8), pp)
    heap_refs = []
    for v in vals:
        if not (v & 1):
            continue
        obj = v & ~1
        if hb <= obj < hb + HEAP_SPAN:
            heap_refs.append(obj)
    resolved = [obj for obj in heap_refs if obj in records]
    checks["pp_heap_refs_resolved"] = bool(heap_refs) and len(resolved) == len(heap_refs)

    def set_runtime():
        for name, r in REG.items():
            uc.reg_write(r, 0xA000 + int(name[1:]))
        # 走 dispatch/PP getter 快路径;快照原值 0xffff... 会导致 b.ls 进冷路径
        uc.mem_write(meta["x26_untag"] + 0x48, struct.pack("<Q", 0))
        uc.reg_write(REG["x27"], meta["x27_untag"])
        uc.reg_write(REG["x21"], meta["x21_untag"])
        uc.reg_write(REG["x26"], meta["x26_untag"])
        uc.reg_write(REG["x22"], hb | 1)
        uc.reg_write(REG["x15"], STACK)
        uc.reg_write(REG["x30"], PARK)
        uc.mem_write(STACK, b"\x00" * 0x400)

    # --- 真实 PP getter:返回的 tagged 指针必须能落到对象图真实对象体 ---
    log("")
    log("=== 验证:真实 PP getter 返回值解析到对象图 ===")
    pp_cases = []
    for va, imm, off in PP_GETTERS:
        slot = meta["x27_untag"] + imm + off
        want_tagged = struct.unpack_from("<Q", pp, imm + off)[0]
        set_runtime()
        err = None
        try:
            uc.emu_start(meta["bias_app"] + va, PARK, count=2000)
        except UcError as e:
            err = str(e)
        got = uc.reg_read(REG["x0"])
        obj = got & ~1
        rec = records.get(obj)
        ok = (err is None and got == want_tagged and rec is not None and
              bytes(uc.mem_read(obj, rec["size"])) == rec["data"])
        pp_cases.append(dict(getter=hex(va), slot=hex(slot),
                             want_tagged=hex(want_tagged), got=hex(got),
                             object=hex(obj), cid=rec["cid"] if rec else None,
                             object_size=rec["size"] if rec else None,
                             string=decode_string(rec) if rec else None,
                             err=err, ok=ok))
        log("  0x%x -> 0x%x obj=0x%x cid=%s size=%s %s" % (
            va, got, obj, rec["cid"] if rec else "?",
            rec["size"] if rec else "?", "PASS" if ok else "FAIL"))
    checks["pp_getters_resolve_graph"] = all(c["ok"] for c in pp_cases)

    # --- 回归 E25:真实 dispatch 表仍可命中 ---
    log("")
    log("=== 回归:真实 dispatch 表命中 ===")
    disp_cases = []
    for cid in (0x00, 0x5E, 0x64):
        idx = cid + CID_BIAS
        want_target = struct.unpack_from("<Q", disp, idx * 8)[0]
        obj = hb + 0x100000 + cid * 0x10
        uc.mem_write(obj, struct.pack("<Q", (cid & 0xFFFFF) << 12))
        set_runtime()
        uc.reg_write(REG["x1"], obj + 1)
        hits = []
        def hook(uc_, addr, size, ud):
            hits.append(addr)
        h = uc.hook_add(UC_HOOK_CODE, hook, begin=want_target, end=want_target)
        err = None
        try:
            uc.emu_start(meta["bias_app"] + DISPATCH_ENTRY, PARK, count=12)
        except UcError as e:
            err = str(e)
        uc.hook_del(h)
        ok = bool(hits) and (err is None or "FETCH" not in str(err))
        disp_cases.append(dict(cid=hex(cid), index=hex(idx),
                               want_target=hex(want_target),
                               hits=[hex(x) for x in hits[:3]], err=err, ok=ok))
        log("  cid=0x%-4x target=0x%x %s" % (
            cid, want_target, "PASS" if ok else "FAIL"))
    checks["dispatch_still_works"] = all(c["ok"] for c in disp_cases)

    all_ok = all(checks.values())
    log("")
    log("=== E26 结论: %s (%d/%d checks) ===" % (
        "PASS" if all_ok else "FAIL", sum(checks.values()), len(checks)))

    report = dict(
        experiment="E26: 真机 PP 堆对象引用图离线回放 + 真实机器码验证",
        time=datetime.datetime.now().isoformat(timespec="seconds"),
        verdict="PASS" if all_ok else "FAIL",
        passed=sum(checks.values()), total=len(checks),
        input=dict(libapp=args.libapp, sha256=sha, snap_dir=args.snap),
        meta_e25=meta, meta_e26=gmeta, checks=checks,
        object_summary=dict(
            records=len(order),
            bytes_total=sum(r["size"] for r in order),
            cid_histogram=collections.Counter(r["cid"] for r in order).most_common(12),
            flags_histogram=dict(collections.Counter(r["flags"] for r in order)),
            pp_heap_refs=len(heap_refs), pp_heap_refs_resolved=len(resolved),
            sample=[dict(addr=hex(r["addr"]), cid=r["cid"], size=r["size"],
                         flags=r["flags"]) for r in order[:8]]),
        pp_getters=pp_cases, dispatch=disp_cases,
        limits=[
            "已含 64-bit tagged 引用与 cid=7/11 压缩指针闭包;VM 运行时 native 结构仍需单独 dump",
            "6 个 size_tag=0 且非字符串的对象只 dump 0x100 fallback 窗口,标记为不完整",
            "25 个变长字符串按 header length 推算大小,未逐类展开 Array/Instance/TypedData",
            "对象按真机地址原样回写;PP 指向的堆对象未做跨设备重定位",
            "dispatch 只验证到 blr 命中真实表项,未展开目标函数体",
        ])
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(("PASS" if all_ok else "FAIL"), "%d/%d" % (sum(checks.values()), len(checks)))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
