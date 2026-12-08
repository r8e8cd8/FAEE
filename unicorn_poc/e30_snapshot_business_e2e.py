#!/usr/bin/env python3
"""E30 —— 用 E25/E26 真机快照现场端到端驱动真实业务函数(ddg)并逐值对照。

与 E24 的区别(这是关键升级):
  E24: 手工构造最小 THR/栈/寄存器环境,libapp.so 用固定 LOAD_BASE 加载。
  E30: 直接复用真机 e25snap 捕获的完整运行时现场 ——
       PP(x27) / dispatch(x21) / THR(x26,0x800) / 9200+ 对象图 / 同地址 bias_app,
       在这个真实现场上调用 ddg wrapper,与真机 e9invoke 18 组 truth 逐值对照。

这回答了一个比 E24 更强的问题:
  "真机 dump 出来的运行时状态,能否原样搬进 Unicorn 并支撑真实业务函数正确执行?"
  若 18/18 通过,则证明 E25/E26 的快照不只是字节一致,而是语义可用。

参数传递按 E24 已验证的 wrapper 约定:
  ddg wrapper 0x3d66c8: stp x29,x30,[x15,#-0x10]! -> x29=x15-0x10
  ldr x1,[x29,#0x10] = [x15 初始值] -> 该处放 Smi(value)
  返回 x0 为 Smi 编码,需 >>1 解码。

用法:
    py -3.12 unicorn_poc/e30_snapshot_business_e2e.py analysis/billd/lib/arm64-v8a/libapp.so \
        --snap unicorn_poc/e29_out/fresh_snap --out unicorn_poc/e29_out/e30_report.json
"""
from __future__ import annotations
import argparse
import datetime
import hashlib
import json
import os
import struct
import sys

from unicorn import Uc, UcError, UC_HOOK_CODE, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import arm64_const as AC

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, Logger
from e25_snapshot import (PARK, STACK, REG, align_page, load_native,
                          map_at, parse_meta)
from e26_graph_replay import parse_meta_e26, parse_objects

ENTRY = 0x3D66C8   # ddg wrapper
INNER = 0x3D6710
TRUTH = [
    (0, 0, "zero"), (1, 1, "identity small"), (2, 2, "identity small"),
    (7, 7, "identity small"), (42, 42, "identity mid"), (-5, -5, "negative"),
    (100, 100, "identity"), (255, 255, "identity"), (1000, 1000, "identity"),
    (65536, 65536, "identity large"), (65, 97, "A->a"), (66, 98, "B->b"),
    (90, 122, "Z->z"), (97, 97, "a stays"), (122, 122, "z stays"),
    (64, 64, "@ unchanged"), (91, 91, "[ unchanged"), (32, 32, "space unchanged"),
]


def smi_encode(v):
    return (v << 1) & 0xFFFFFFFFFFFFFFFF


def smi_decode(x):
    x &= 0xFFFFFFFFFFFFFFFF
    if x & (1 << 63):
        x -= (1 << 64)
    return x >> 1


def build_base(libapp, snap, log):
    """构建真机快照现场一次,返回模板状态(每例重置关键可变部分)。"""
    meta = parse_meta(os.path.join(snap, "e25_meta.txt"))
    gmeta = parse_meta_e26(os.path.join(snap, "e26_meta.txt"))
    pp = open(os.path.join(snap, "e25_pp.bin"), "rb").read()
    disp = open(os.path.join(snap, "e25_dispatch.bin"), "rb").read()
    thr = open(os.path.join(snap, "e25_thr.bin"), "rb").read()
    records, order, _, _ = parse_objects(os.path.join(snap, "e26_objects.bin"))
    data = open(libapp, "rb").read()
    elf = Elf64(data)
    return dict(meta=meta, gmeta=gmeta, pp=pp, disp=disp, thr=thr,
                records=records, order=order, data=data, elf=elf,
                bias=meta["bias_app"])


def run_one(base, value):
    """每个用例独立 Unicorn 实例,避免执行污染快照现场。"""
    meta, gmeta, bias = base["meta"], base["gmeta"], base["bias"]
    log = lambda *a: None
    uc, segs = load_native(base["elf"], bias, log)
    map_at(uc, align_page(STACK) - 0x10000, 0x20000, log, "STACK")
    map_at(uc, align_page(PARK), 0x1000, log, "PARK")
    hb = gmeta["heap_base"]
    map_at(uc, hb, gmeta["max_end"] - hb, log, "HEAP")
    map_at(uc, meta["x21_untag"], len(base["disp"]), log, "DISPATCH")
    map_at(uc, meta["x26_untag"], len(base["thr"]), log, "THR")
    uc.mem_write(meta["x27_untag"], base["pp"])
    uc.mem_write(meta["x21_untag"], base["disp"])
    uc.mem_write(meta["x26_untag"], base["thr"])
    for rec in base["order"]:
        uc.mem_write(rec["addr"], rec["data"])

    for name, r in REG.items():
        uc.reg_write(r, 0xA000 + int(name[1:]))
    # 真实快照现场寄存器
    uc.reg_write(REG["x27"], meta["x27_untag"])
    uc.reg_write(REG["x21"], meta["x21_untag"])
    uc.reg_write(REG["x26"], meta["x26_untag"])
    uc.reg_write(REG["x22"], hb | 1)
    uc.reg_write(REG["x15"], STACK)
    uc.reg_write(REG["x30"], PARK)
    # 快路径阈值:true snapshot THR+0x48=0xffff... 会让 cmp 走冷路径,置 0
    uc.mem_write(meta["x26_untag"] + 0x48, struct.pack("<Q", 0))
    # 参数放 [x15 初始值] = [STACK],wrapper stp 后 [x29+0x10]=[STACK]
    uc.mem_write(STACK, struct.pack("<Q", smi_encode(value)))
    uc.mem_write(STACK + 0x10, b"\x00" * 0x100)

    hits = []

    def on_code(uc_, addr, size, user):
        va = addr - bias
        if va == ENTRY or va == INNER:
            hits.append(hex(va))

    uc.hook_add(UC_HOOK_CODE, on_code)
    err = None
    try:
        uc.emu_start(bias + ENTRY, PARK, count=20000)
    except UcError as e:
        err = str(e)
    x0 = uc.reg_read(REG["x0"])
    pc = uc.reg_read(AC.UC_ARM64_REG_PC)
    return dict(input=value, decoded=smi_decode(x0), x0=hex(x0),
                reached_park=(pc == PARK), err=err,
                hit_entry=hex(ENTRY) in hits, hit_inner=hex(INNER) in hits)


def main():
    ap = argparse.ArgumentParser(description="E30 真机快照现场业务函数端到端")
    ap.add_argument("libapp")
    ap.add_argument("--snap", default="unicorn_poc/e29_out/fresh_snap")
    ap.add_argument("--out", default="unicorn_poc/e29_out/e30_report.json")
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    log = Logger(os.path.join(os.path.dirname(args.out), "e30.log"))

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    base = build_base(args.libapp, args.snap, log)
    log("E30 —— 真机快照现场端到端驱动 ddg (18 组 truth 对照)")
    log("libapp sha256=%s" % sha[:16])
    log("bias_app=0x%x PP=0x%x DISP=0x%x THR=0x%x len_thr=%s" % (
        base["bias"], base["meta"]["x27_untag"], base["meta"]["x21_untag"],
        base["meta"]["x26_untag"], hex(len(base["thr"]))))
    log("对象数=%d" % len(base["order"]))

    cases = []
    for value, want, note in TRUTH:
        r = run_one(base, value)
        r["want"] = want
        r["note"] = note
        r["ok"] = (r["decoded"] == want and r["reached_park"] and r["err"] is None)
        cases.append(r)
        log("  %-18s in=%-7d want=%-7d got=%-7d %s" % (
            note, value, want, r["decoded"], "OK" if r["ok"] else "FAIL"))

    passed = sum(1 for c in cases if c["ok"])
    all_ok = passed == len(TRUTH)
    report = dict(
        experiment="E30: 真机 E25/E26 快照现场端到端驱动 ddg 业务函数",
        time=datetime.datetime.now().isoformat(timespec="seconds"),
        verdict="PASS" if all_ok else "FAIL", passed=passed, total=len(TRUTH),
        input=dict(libapp=args.libapp, sha256=sha, snap_dir=args.snap,
                   bias_app=hex(base["bias"]),
                   thr_len=hex(len(base["thr"])),
                   objects=len(base["order"])),
        target=dict(name="ddg", entry=hex(ENTRY), inner=hex(INNER),
                    semantic="ASCII uppercase->lowercase"),
        truth_source="E24 TRUTH = analysis/new_device/ddg_truth.log + ddg_letters.log (18 组)",
        cases=cases,
        notes=[
            "现场来自真机 e25snap/e26graph: PP/dispatch/THR(0x800)/对象图全部真机 dump",
            "THR+0x48 快路径阈值置 0(与 E24/E25 一致),其余现场字节不变",
            "wrapper 栈传参 + Smi 编解码与 E24 一致,确保与真机 truth 同口径",
        ])
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    log("=== E30 结论: %s %d/%d ===" % ("PASS" if all_ok else "FAIL", passed, len(TRUTH)))
    print(("PASS" if all_ok else "FAIL"), "%d/%d" % (passed, len(TRUTH)))
    for c in cases:
        if not c["ok"]:
            print("  FAIL %s in=%d want=%d got=%s park=%s err=%s" % (
                c["note"], c["input"], c["want"], c["decoded"],
                c["reached_park"], c["err"]))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
