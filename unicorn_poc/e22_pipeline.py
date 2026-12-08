#!/usr/bin/env python3
"""E22 —— 把 E21 真机 dump 的对象送入 Unicorn,由真实 PP getter 机器码读出并 decode。

三段闭环:
  1) 真机 dump(e21dump)  -> 对象 slots + truth
  2) Unicorn 重放(e20 PP getter 0x2bde10) -> x0 = 重定位后的 tagged 对象
  3) 离线 decode(e21_dump_decode) -> 可读字符串,与 truth 比对

注意:真机堆地址不能直接用,对象被重定位到 Unicorn HEAP;这是沙箱化的必要一步,
数据 bytes 原样来自真机 dump,没有伪造字段。

用法:
    py -3.12 unicorn_poc/e22_pipeline.py analysis/billd/lib/arm64-v8a/libapp.so \
        --e21 unicorn_poc/e21_out/e21_report.json --out unicorn_poc/e22_out
"""
from __future__ import annotations
import argparse
import datetime
import json
import os
import struct
import sys

from unicorn import arm64_const as AC
from unicorn import UcError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, load, Logger
from e21_dump_decode import decode_onebyte

LOAD_BASE = 0x400000
STACK_TOP = 0x30000000
STACK_SIZE = 0x100000
STACK_INIT = STACK_TOP - 0x1000
PARK = 0x20000000
PP_BASE = 0x24000000
HEAP = 0x22000000
PP_SLOT = PP_BASE + 0x1C000 + 0xA8
PP_GETTER = 0x2BDE10
REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 29)}


def main():
    ap = argparse.ArgumentParser(description="E22 真机 dump -> Unicorn -> decode")
    ap.add_argument("libapp")
    ap.add_argument("--e21", default="unicorn_poc/e21_out/e21_report.json")
    ap.add_argument("--out", default="unicorn_poc/e22_out")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e22.log"))

    e21 = json.load(open(args.e21, encoding="utf-8"))
    cases = []
    data = open(args.libapp, "rb").read()
    elf = Elf64(data)
    uc, segs = load(elf, LOAD_BASE, log)
    uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)
    uc.mem_map(PARK, 0x1000)
    uc.mem_map(PP_BASE, 0x100000)
    uc.mem_map(HEAP, 0x100000)
    log("E22 —— 真机 dump 对象送入 Unicorn PP getter")
    log("PP getter=0x%x slot=0x%x" % (PP_GETTER, PP_SLOT))

    for n, c in enumerate(e21["cases"]):
        dump = c["dump"]
        slots = {int(k): (int(v, 16) if isinstance(v, str) else int(v))
                 for k, v in dump["slots"].items()}
        truth = dump["truth"]
        obj = HEAP + 0x10000 + n * 0x100
        for off, val in slots.items():
            uc.mem_write(obj + off * 4, struct.pack("<I", val))
        tagged = obj | 1
        uc.mem_write(PP_SLOT, struct.pack("<Q", tagged))

        for name, r in REG.items():
            uc.reg_write(r, 0xA000 + int(name[1:]))
        uc.reg_write(AC.UC_ARM64_REG_X27, PP_BASE)
        uc.reg_write(AC.UC_ARM64_REG_X15, STACK_INIT)
        uc.reg_write(AC.UC_ARM64_REG_X30, PARK)
        uc.mem_write(STACK_INIT, b"\x00" * 0x200)
        err = None
        try:
            uc.emu_start(LOAD_BASE + PP_GETTER, PARK, count=10000)
        except UcError as e:
            err = str(e)
        x0 = uc.reg_read(AC.UC_ARM64_REG_X0)
        pc = uc.reg_read(AC.UC_ARM64_REG_PC)

        raw = bytes(uc.mem_read(obj, 64))
        got_slots = {i: struct.unpack("<I", raw[i * 4:i * 4 + 4])[0] for i in range(16)}
        dec = decode_onebyte(got_slots)
        checks = {
            "pp_getter_returned_tagged": x0 == tagged,
            "reached_park": pc == PARK,
            "no_error": err is None,
            "decoded_cid_supported": dec.get("cid") in (94, 95),
            "decoded_value_matches_truth": dec.get("value") == truth,
        }
        ok = all(checks.values())
        cases.append(dict(source=dump["source"], truth=truth,
                          reloc_tagged=hex(tagged), pp_getter_x0=hex(x0),
                          decoded=dec, checks=checks, ok=ok))
        log("  %s -> x0=0x%x tagged=0x%x value=%r %s" % (
            dump["source"], x0, tagged, dec.get("value"), "PASS" if ok else "FAIL"))

    passed = sum(1 for c in cases if c["ok"])
    verdict = "PASS" if passed == len(cases) and cases else "FAIL"
    report = dict(experiment="E22: 真机 dump -> Unicorn PP getter -> decode",
                  time=datetime.datetime.now().isoformat(timespec="seconds"),
                  verdict=verdict, passed=passed, total=len(cases), cases=cases)
    with open(os.path.join(args.out, "e22_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    log("=== E22 结论: %s %d/%d ===" % (verdict, passed, len(cases)))
    print(verdict, passed, "/", len(cases))
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
