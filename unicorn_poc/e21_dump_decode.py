#!/usr/bin/env python3
"""E21 —— 真机 dump → 离线独立 decode 最小闭环。

输入是 faee_probe 的 e21dump stage 在真机 isolate 里 dump 出的原始对象 slots；
本脚本不调用 Dart API、不依赖 C 侧解码结果，只按 AOT OneByteString 布局独立
还原对象，并与真机 Dart_StringToCString 给出的 truth 逐字段比对。

Dart AOT arm64 / 3.11.5 OneByteString 布局:
  +0x00 tags_       -> cid = (slot[0] >> 12) & 0xFFFFF  (OneByteString = 94)
  +0x08 length_     -> SmI, slot[2] >> 1
  +0x10 data[]      -> slot[4..] 小端 32 位字,取 length 字节

用法:
    py -3.12 unicorn_poc/e21_dump_decode.py unicorn_poc/e21_out/e21_dump*.log
"""
from __future__ import annotations
import argparse
import datetime
import json
import os
import re
import struct
import sys


def parse_dump(path):
    text = open(path, encoding="utf-8", errors="replace").read()

    def grab(pattern):
        m = re.search(pattern, text)
        return m.group(1) if m else None

    slots = {}
    for m in re.finditer(r"\[E21DUMP\] slot\[(\d+)\]=0x([0-9a-fA-F]+)", text):
        slots[int(m.group(1))] = int(m.group(2), 16)

    return dict(
        source=os.path.basename(path),
        hb=grab(r"\[E21DUMP\] hb=0x([0-9a-fA-F]+)"),
        null=grab(r"\[E21DUMP\] null=0x([0-9a-fA-F]+)"),
        tagged=grab(r" tagged=0x([0-9a-fA-F]+)"),
        untagged=grab(r" untagged=0x([0-9a-fA-F]+)"),
        dump_cid=grab(r"\[E21DUMP\].*cid=(\d+)"),
        truth=grab(r'\[E21DUMP\] truth="([^"]*)"'),
        truth_len=grab(r"\[E21DUMP\] truth=\"[^\"]*\" len=(\d+)"),
        slots=slots,
    )


def decode_onebyte(slots):
    """兼容 OneByteString(cid=94, Latin-1)与 TwoByteString(cid=95, UTF-16LE)。"""
    if 0 not in slots or 2 not in slots:
        return dict(ok=False, error="missing header/length slot")
    header = slots[0]
    cid = (header >> 12) & 0xFFFFF
    if cid not in (94, 95):
        return dict(ok=False, error="unsupported cid %d" % cid, cid=cid)
    length = struct.unpack("<i", struct.pack("<I", slots[2]))[0] >> 1
    if length < 0 or length > 4096:
        return dict(ok=False, error="bad length %d" % length, cid=cid, length=length)
    nbytes = length if cid == 94 else length * 2
    nwords = (nbytes + 3) // 4
    if any((4 + i) not in slots for i in range(nwords)):
        return dict(ok=False, error="missing data slots", cid=cid, length=length)
    raw = b"".join(struct.pack("<I", slots[4 + i]) for i in range(nwords))
    try:
        value = raw[:nbytes].decode("ascii" if cid == 94 else "utf-16-le")
    except UnicodeDecodeError as e:
        return dict(ok=False, error="decode error: %s" % e, cid=cid, length=length)
    return dict(ok=True, cid=cid, length=length, value=value,
                header=hex(header), raw_bytes=raw[:nbytes].hex())


def main():
    ap = argparse.ArgumentParser(description="E21 真机 dump → 离线 decode")
    ap.add_argument("logs", nargs="+", help="e21dump 输出日志")
    ap.add_argument("--out", default="unicorn_poc/e21_out/e21_report.json")
    args = ap.parse_args()

    cases = []
    for path in args.logs:
        d = parse_dump(path)
        dec = decode_onebyte(d["slots"])
        checks = {
            "cid_supported": dec.get("cid") in (94, 95),
            "cid_matches_dump": str(dec.get("cid")) == d["dump_cid"] if d["dump_cid"] else False,
            "length_sane": 0 < dec.get("length", -1) <= 4096,
            "value_matches_truth": dec.get("value") == d["truth"],
            "tagged_is_untagged_plus_1": (
                int(d["tagged"], 16) == int(d["untagged"], 16) + 1
                if d["tagged"] and d["untagged"] else False),
        }
        cases.append(dict(dump=d, decoded=dec, checks=checks,
                          ok=dec.get("ok", False) and all(checks.values())))
        print("[%s] dump cid=%s truth=%r -> decode cid=%s len=%s value=%r  %s" % (
            d["source"], d["dump_cid"], d["truth"], dec.get("cid"),
            dec.get("length"), dec.get("value"), "PASS" if cases[-1]["ok"] else "FAIL"))

    passed = sum(1 for c in cases if c["ok"])
    verdict = "PASS" if passed == len(cases) and cases else "FAIL"
    report = dict(experiment="E21: 真机 dump -> 离线 decode 最小闭环",
                  time=datetime.datetime.now().isoformat(timespec="seconds"),
                  verdict=verdict, passed=passed, total=len(cases), cases=cases)
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(verdict, passed, "/", len(cases), "->", args.out)
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
