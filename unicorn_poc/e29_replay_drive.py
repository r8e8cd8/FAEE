#!/usr/bin/env python3
"""E29b —— 用 E25/E26 真机快照实际驱动候选函数,验证端到端回放。

复用 E27 的现场构建(真机 PP/dispatch/THR/对象图同地址写回),对
e29_candidates.json 筛出的候选逐个 emu_start。判定:

  COMPLETED  执行到 ret 并返回 PARK(LR 停靠) —— 端到端跑通
  BLOCKED    内存/取指错误 —— 记录第一个卡点(精确缺口)
  TIMEOUT    超过指令上限 —— 可能死循环或未命中 ret

对 COMPLETED 的函数,解析 x0 返回值:
  - Smi(tagged 最低位=0):直接解出整数
  - heap object(tagged 最低位=1):查 E26 对象图,解析 cid / String 内容
这能证明"真实对象池支撑的函数在沙箱里返回了真实对象",而不是只跑通指令。

用法:
    py -3.12 unicorn_poc/e29_replay_drive.py analysis/billd/lib/arm64-v8a/libapp.so \
        --snap unicorn_poc/e26_out --candidates unicorn_poc/e29_out/e29_candidates.json \
        --out unicorn_poc/e29_out/e29_drive.json --limit 13
"""
from __future__ import annotations
import argparse
import datetime
import json
import os
import struct
import sys

from unicorn import (Uc, UcError, UC_HOOK_CODE, UC_HOOK_MEM_INVALID,
                     UC_ARCH_ARM64, UC_MODE_ARM)
from unicorn import arm64_const as AC

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, Logger
from e25_snapshot import (PARK, STACK, REG, align_page, load_native,
                          map_at, parse_meta)
from e26_graph_replay import parse_meta_e26, parse_objects

PC = AC.UC_ARM64_REG_PC
HEAP_SPAN = 0x100000000
CID_ONE_BYTE_STRING = 94
CID_TWO_BYTE_STRING = 95


def build_uc(libapp, snap, log):
    """构建与 E27 完全一致的真机快照现场,返回 (uc, meta, gmeta, objects_by_addr)。"""
    meta = parse_meta(os.path.join(snap, "e25_meta.txt"))
    gmeta = parse_meta_e26(os.path.join(snap, "e26_meta.txt"))
    pp = open(os.path.join(snap, "e25_pp.bin"), "rb").read()
    disp = open(os.path.join(snap, "e25_dispatch.bin"), "rb").read()
    thr = open(os.path.join(snap, "e25_thr.bin"), "rb").read()
    records, order, _, _ = parse_objects(os.path.join(snap, "e26_objects.bin"))
    data = open(libapp, "rb").read()
    elf = Elf64(data)
    bias = meta["bias_app"]

    uc, segs = load_native(elf, bias, log)
    map_at(uc, align_page(STACK) - 0x10000, 0x20000, log, "STACK")
    map_at(uc, align_page(PARK), 0x1000, log, "PARK")
    hb = gmeta["heap_base"]
    map_at(uc, hb, gmeta["max_end"] - hb, log, "HEAP")
    map_at(uc, meta["x21_untag"], len(disp), log, "DISPATCH")
    map_at(uc, meta["x26_untag"], len(thr), log, "THR")
    uc.mem_write(meta["x27_untag"], pp)
    uc.mem_write(meta["x21_untag"], disp)
    uc.mem_write(meta["x26_untag"], thr)
    for rec in order:
        uc.mem_write(rec["addr"], rec["data"])

    by_addr = {rec["addr"]: rec for rec in order}
    return uc, meta, gmeta, by_addr, bias


def setup_context(uc, meta, gmeta):
    hb = gmeta["heap_base"]
    for name, r in REG.items():
        uc.reg_write(r, 0xA000 + int(name[1:]))
    uc.mem_write(meta["x26_untag"] + 0x48, struct.pack("<Q", 0))
    uc.reg_write(REG["x27"], meta["x27_untag"])
    uc.reg_write(REG["x21"], meta["x21_untag"])
    uc.reg_write(REG["x26"], meta["x26_untag"])
    uc.reg_write(REG["x22"], hb | 1)
    uc.reg_write(REG["x15"], STACK)
    uc.reg_write(REG["x30"], PARK)
    uc.mem_write(STACK, b"\x00" * 0x1000)


def decode_return(x0, by_addr, gmeta):
    """解析返回值。返回 (kind, detail)。"""
    if x0 == 0:
        return ("ZERO", "x0=0")
    if (x0 & 1) == 0:
        smi = struct.unpack("<q", struct.pack("<Q", x0))[0] >> 1
        return ("SMI", dict(raw=hex(x0), value=smi))
    obj = x0 & ~1
    rec = by_addr.get(obj)
    if rec is None:
        return ("HEAP_UNRESOLVED", dict(raw=hex(x0), untag=hex(obj)))
    body = rec["data"]
    if len(body) < 8:
        return ("HEAP", dict(raw=hex(x0), cid=rec["cid"], bytes=len(body)))
    tags = struct.unpack_from("<I", body, 0)[0]
    cid = (tags >> 12) & 0xFFFFF
    info = dict(raw=hex(x0), untag=hex(obj), cid=cid, bytes=len(body))
    if cid in (CID_ONE_BYTE_STRING, CID_TWO_BYTE_STRING) and len(body) >= 16:
        smi = struct.unpack_from("<i", body, 8)[0]
        n = smi >> 1
        if 0 <= n < 256:
            start = 16
            raw = body[start:start + (n if cid == CID_ONE_BYTE_STRING else n * 2)]
            try:
                text = raw.decode("latin-1" if cid == CID_ONE_BYTE_STRING else "utf-16-le")
                info["string"] = text[:80]
            except Exception:
                info["string_bytes"] = raw[:40].hex()
    return ("HEAP_OBJECT", info)


def drive_one(libapp, snap, entry, log, max_insns=4000, x0=None, x1=None):
    uc, meta, gmeta, by_addr, bias = build_uc(libapp, snap, log)
    setup_context(uc, meta, gmeta)
    if x0 is not None:
        uc.reg_write(REG["x0"], x0)
    if x1 is not None:
        uc.reg_write(REG["x1"], x1)

    trace = []
    first_error = {"kind": None}

    def on_code(uc_, addr, size, user):
        if len(trace) < max_insns:
            trace.append(addr)
        if len(trace) >= max_insns:
            try:
                uc_.emu_stop()
            except Exception:
                pass

    def on_mem_invalid(uc_, access, addr, size, value, user):
        if first_error["kind"] is None:
            parts = []
            if access & 16: parts.append("READ")
            if access & 32: parts.append("WRITE")
            if access & 64: parts.append("FETCH")
            first_error.update(kind="+".join(parts) or str(access), access=access,
                               addr=addr, size=size,
                               pc=trace[-1] if trace else 0)
        return False

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_INVALID, on_mem_invalid)

    err = None
    try:
        uc.emu_start(bias + entry, PARK, count=max_insns)
    except UcError as e:
        err = str(e)
    end_pc = uc.reg_read(PC)
    x0_val = uc.reg_read(REG["x0"])
    kind, detail = decode_return(x0_val, by_addr, gmeta)

    if err is None and end_pc == PARK:
        verdict = "COMPLETED"
    elif err is not None:
        verdict = "BLOCKED"
    else:
        verdict = "TIMEOUT"

    return dict(entry=hex(entry), verdict=verdict, insns=len(trace),
                last_pc=hex(trace[-1]) if trace else None,
                end_pc=hex(end_pc), uc_error=err,
                return_x0=hex(x0_val), return_kind=kind, return_detail=detail,
                first_error=first_error if first_error["kind"] else None,
                trace=[hex(x) for x in trace[:64]])


def main():
    ap = argparse.ArgumentParser(description="E29b 真机快照驱动候选函数")
    ap.add_argument("libapp")
    ap.add_argument("--snap", default="unicorn_poc/e26_out")
    ap.add_argument("--candidates", default="unicorn_poc/e29_out/e29_candidates.json")
    ap.add_argument("--out", default="unicorn_poc/e29_out/e29_drive.json")
    ap.add_argument("--limit", type=int, default=13)
    ap.add_argument("--max-insns", type=int, default=4000)
    ap.add_argument("--entry", type=str, default=None,
                    help="只跑单个入口(如 0x6c25c4)")
    ap.add_argument("--x0", type=str, default=None,
                    help="初始 x0(如 0x2a = Smi 21),默认哨兵值")
    ap.add_argument("--x1", type=str, default=None,
                    help="初始 x1(如 0x82 = Smi 65 'A'),默认哨兵值")
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    log = Logger(os.path.join(os.path.dirname(args.out), "e29_drive.log"))

    cand = json.load(open(args.candidates, encoding="utf-8"))
    entries = [int(args.entry, 16)] if args.entry else [
        int(c["entry"], 16) for c in cand["candidate_list"][:args.limit]]
    x0 = int(args.x0, 16) if args.x0 else None
    x1 = int(args.x1, 16) if args.x1 else None
    log("E29b —— 真机快照驱动 %d 个候选函数 (x0=%s x1=%s)" % (
        len(entries), hex(x0) if x0 is not None else "sentinel",
        hex(x1) if x1 is not None else "sentinel"))

    results = []
    for entry in entries:
        log("--- 驱动 0x%x ---" % entry)
        r = drive_one(args.libapp, args.snap, entry, log, args.max_insns, x0, x1)
        results.append(r)
        log("  %s insns=%d last=%s x0=%s (%s) err=%s" % (
            r["verdict"], r["insns"], r["last_pc"], r["return_x0"],
            r["return_kind"], r["uc_error"]))
        if r["first_error"]:
            log("  first_error=%s" % json.dumps(r["first_error"], ensure_ascii=False))

    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    report = dict(
        experiment="E29b: E25/E26 真机快照驱动依赖 PP 的真实函数",
        time=datetime.datetime.now().isoformat(timespec="seconds"),
        verdict="DRIVEN", snap_dir=args.snap,
        x0=hex(x0) if x0 is not None else "sentinel",
        x1=hex(x1) if x1 is not None else "sentinel",
        summary=dict(total=len(results), by_verdict=counts),
        results=results,
        limits=[
            "设备离线,未做真机 truth 逐值对照;COMPLETED 表示机器码层跑通并返回",
            "x0 默认哨兵值;部分函数期待真实参数,需后续用真机捕获的实参重放",
            "E26 一跳对象图未做字段传递闭包,返回对象若未被 PP 直接引用会 HEAP_UNRESOLVED",
        ])
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("DRIVEN total=%d %s" % (len(results), counts))
    for r in results:
        print("  %s %-9s insns=%-5d x0=%s %s" % (
            r["entry"], r["verdict"], r["insns"], r["return_x0"], r["return_kind"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
