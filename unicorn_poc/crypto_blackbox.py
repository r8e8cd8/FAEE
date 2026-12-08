#!/usr/bin/env python3
"""Crypto Blackbox —— 闭源 App(BilldDesk) 加密/哈希函数黑盒还原验证。

设计原则（与 crypto_e2e.py 的关键区别）：
  * 不引用任何 Dart 源码 / SDK 参考实现 / Python 期望值计算；
  * 真机 AOT 直调(e20hash)的结果是唯一真值；
  * Unicorn 离线执行同一 libapp.so 的同一地址、同一参数，去对齐真机真值。
  这样即使分析者完全看不到 App 源码，也能验证"工具还原的加密函数输出 = 真机输出"。

样本: BilldDesk（商业闭源远程桌面 App, apk/BilldDesk_v0.659.0.apk）
  libapp.so 的 RootLibrary = "Rbi"(混淆名,无源码可读)。
入口: E18e 对机器码结构识别 + 24/24 差分(unicorn_poc/e20_out/billd_e18e_blackbox/
  e18e_report.json),不依赖符号名。

用法:
  py -3.12 unicorn_poc/crypto_blackbox.py --per-func 10
"""
from __future__ import annotations
import argparse
import json
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import e18e_final as E  # noqa: E402  仅复用 Unicorn 加载器/执行器(机器码层,无源码语义)

ROOT = os.path.dirname(HERE)
LIBAPP = os.path.join(ROOT, "analysis/billd/lib/arm64-v8a/libapp.so")
REPORT_DIR = os.path.join(HERE, "crypto_blackbox_out")
REPORT = os.path.join(REPORT_DIR, "crypto_blackbox_report.json")
ENTRY_REPORT = os.path.join(HERE, "e20_out/billd_e18e_blackbox/e18e_report.json")

DEVICE_DIR = "/data/local/tmp/faee_billd"
DEVICE_PROBE = DEVICE_DIR + "/faee_probe"

# 从 E18e 报告读取入口(机器码识别,24/24 差分);不在脚本里硬编码语义
TARGETS = ("hash2", "hash3", "hash4", "hash5")


def load_entries():
    d = json.load(open(ENTRY_REPORT, encoding="utf-8"))
    out = {}
    for r in d["family"]:
        name = r["identification"].split(".")[-1]
        if name in TARGETS and r["differential"] == "24/24" and r["slots_match_sdk"]:
            regs = [s for s in r["param_slots"] if s.startswith("x")]
            out[name] = dict(entry=int(r["entry"], 16), slots=regs)
    return out


def unicorn_run(entry, reg_vals):
    log = E.Logger(os.path.join(REPORT_DIR, "e18e_reuse.log"))
    data = open(LIBAPP, "rb").read()
    uc, _ = E.load(E.Elf64(data), E.LOAD_BASE, log)
    uc.mem_map(E.STACK_TOP - E.STACK_SIZE, E.STACK_SIZE)
    uc.mem_map(E.PARK, 0x1000)
    ex = E.Exec(uc)
    return ex.run(entry, reg_vals)


def adb_native(entry, vals):
    args = " ".join(str(v & 0xFFFFFFFFFFFFFFFF) for v in vals)
    inner = "%s %s e20hash %x %d %s" % (DEVICE_PROBE, DEVICE_DIR, entry, len(vals), args)
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    p = subprocess.run(["adb", "shell", inner], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=60, env=env)
    out = p.stdout + p.stderr
    marker = "[E20HASH] result u="
    i = out.find(marker)
    if i < 0:
        return None, out[-500:]
    return int(out[i + len(marker):].split()[0], 16), out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-func", type=int, default=10)
    ap.add_argument("--seed", type=int, default=20261204)
    args = ap.parse_args()
    os.makedirs(REPORT_DIR, exist_ok=True)
    entries = load_entries()
    rng = random.Random(args.seed)
    rows = []
    for name in TARGETS:
        t = entries[name]
        for _ in range(args.per_func):
            vals = [rng.randrange(0, 1 << 32) for _ in t["slots"]]
            reg_vals = {slot: v for slot, v in zip(t["slots"], vals)}
            nat, raw = adb_native(t["entry"], vals)
            uni = unicorn_run(t["entry"], reg_vals)
            # 纯黑盒对照:真机真值 vs 离线执行,不计算任何参考值
            u_ok = bool(uni and uni["ok"])
            match = bool(nat is not None and uni and uni["x0"] == nat)
            row = dict(func=name, entry=hex(t["entry"]),
                       args=[hex(v) for v in vals],
                       native_truth=(hex(nat) if nat is not None else None),
                       unicorn=(hex(uni["x0"]) if uni else None),
                       unicorn_clean=u_ok, match=match)
            rows.append(row)
            print("BLACKBOX %-6s args=%d native=%-10s unicorn=%-10s clean=%-5s %s" % (
                name, len(vals), row["native_truth"], row["unicorn"], u_ok,
                "PASS" if match else "FAIL"))

    passed = sum(1 for r in rows if r["match"])
    doc = dict(experiment="Crypto Blackbox: 闭源 App 加密/哈希函数黑盒还原",
               sample="BilldDesk v0.659.0 (闭源商业 App, RootLibrary=Rbi)",
               method="真机 AOT 直调(e20hash) = 唯一真值;Unicorn 离线执行同地址同参数对齐;不引用源码/参考实现",
               entry_source="E18e 机器码结构识别 + 24/24 差分 (billd_e18e_blackbox/e18e_report.json)",
               device=subprocess.run("adb shell getprop ro.product.model", shell=True,
                                     capture_output=True, text=True).stdout.strip(),
               passed=passed, total=len(rows), rows=rows)
    with open(REPORT, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    print("BLACKBOX_SUMMARY %d/%d report=%s" % (passed, len(rows), REPORT))
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
