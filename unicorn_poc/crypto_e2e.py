#!/usr/bin/env python3
"""Crypto E2E —— 用 FAEE 还原真实 Dart AOT 加密/哈希函数(SystemHash.hash2-hash5)。

三方逐值对照:
  1) Python 参考实现(来自 SDK internal.dart 的 SystemHash, E18e 差分验证)
  2) Unicorn 离线执行 libapp.so 的真实 AOT 代码(E18e Exec)
  3) 真机 e20hash 直接调用同一 AOT 地址(faee_probe,纯汇编 trampoline)

样本: LocalSend 1.19.0 (analysis/autobuild_localsend/binaries/lib/arm64-v8a/libapp.so)
入口:vaddr 由 E18e 对本样本静态识别 + 24/24 差分验证得出,非猜测。
用法:
  py -3.12 unicorn_poc/crypto_e2e.py
  py -3.12 unicorn_poc/crypto_e2e.py --native-only   # 只做真机侧(设备在线时)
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

import e18e_final as E  # noqa: E402  (复用 sys_hash / Exec / load / 常量)

ROOT = os.path.dirname(HERE)
LIBAPP = os.path.join(ROOT, "analysis/autobuild_localsend/binaries/lib/arm64-v8a/libapp.so")
REPORT_DIR = os.path.join(HERE, "crypto_out")
REPORT = os.path.join(REPORT_DIR, "crypto_e2e_report.json")

# E18e 对本样本识别的入口(24/24 differential, slots_match_sdk=True)
TARGETS = {
    "hash2": dict(entry=0xBA02D4, slots=["x1", "x2", "x3"]),
    "hash3": dict(entry=0xBA0230, slots=["x1", "x2", "x3", "x5"]),
    "hash4": dict(entry=0xBA0168, slots=["x1", "x2", "x3", "x5", "x6"]),
    "hash5": dict(entry=0xBA007C, slots=["x1", "x2", "x3", "x5", "x6", "x7"]),
}

DEVICE_DIR = "/data/local/tmp/faee"
# e20hash/e20raw 在独立探针里;faee_host 是早期编译验证版,不含这些 stage
DEVICE_HOST = DEVICE_DIR + "/faee_probe"


def unicorn_run(entry, reg_vals):
    log = E.Logger(os.path.join(REPORT_DIR, "e18e_reuse.log"))
    data = open(LIBAPP, "rb").read()
    uc, _ = E.load(E.Elf64(data), E.LOAD_BASE, log)
    uc.mem_map(E.STACK_TOP - E.STACK_SIZE, E.STACK_SIZE)
    uc.mem_map(E.PARK, 0x1000)
    ex = E.Exec(uc)
    r = ex.run(entry, reg_vals)
    return r


def adb_native(entry, vals):
    """真机 e20hash: 参数按 x1,x2,x3,x5,x6,x7 槽位顺序传入。"""
    args = " ".join(str(v & 0xFFFFFFFFFFFFFFFF) for v in vals)
    inner = "%s %s e20hash %x %d %s" % (
        DEVICE_HOST, DEVICE_DIR, entry, len(vals), args)
    # MSYS_NO_PATHCONV: 防止 Git Bash 把 /data/local/tmp 改写成 Windows 路径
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
    ap.add_argument("--native-only", action="store_true")
    ap.add_argument("--seed", type=int, default=20261204)
    ap.add_argument("--per-func", type=int, default=6)
    args = ap.parse_args()
    os.makedirs(REPORT_DIR, exist_ok=True)

    rng = random.Random(args.seed)
    rows = []
    for name, t in TARGETS.items():
        n = len(t["slots"])
        for i in range(args.per_func):
            vals = [rng.randrange(0, 1 << 32) for _ in range(n)]
            # SystemHash.hashN(v1..vN-1, seed):末位是 seed,前面是待混合值
            expect = E.sys_hash(vals[-1], vals[:-1]) & 0xFFFFFFFF
            reg_vals = {slot: v for slot, v in zip(t["slots"], vals)}
            uni = unicorn_run(t["entry"], reg_vals) if not args.native_only else None
            nat, raw = adb_native(t["entry"], vals)
            u_ok = bool(uni and uni["ok"] and uni["x0"] == expect)
            n_ok = bool(nat is not None and nat == expect)
            row = dict(func=name, entry=hex(t["entry"]), args=[hex(v) for v in vals],
                       expect=hex(expect), unicorn=(hex(uni["x0"]) if uni else None),
                       unicorn_ok=u_ok, native=(hex(nat) if nat is not None else None),
                       native_ok=n_ok, match=(u_ok and n_ok) if uni else n_ok)
            rows.append(row)
            print("CRYPTO %-6s args=%-3d expect=%-10s uni=%-10s(%s) native=%-10s(%s) %s" % (
                name, n, row["expect"], row["unicorn"], "ok" if u_ok else "X",
                row["native"], "ok" if n_ok else "X", "PASS" if row["match"] else "FAIL"))

    passed = sum(1 for r in rows if r["match"])
    doc = dict(experiment="Crypto E2E: FAEE 还原 Dart AOT 哈希/加密原语",
               sample="LocalSend 1.19.0 / libapp.so (arm64)",
               method="E18e 静态识别(24/24差分) → Unicorn 离线执行 → 真机 e20hash 逐值对照",
               reference="SDK SystemHash (internal.dart), E18e 已验证",
               device=subprocess.run("adb shell getprop ro.product.model", shell=True,
                                     capture_output=True, text=True).stdout.strip(),
               passed=passed, total=len(rows), rows=rows)
    with open(REPORT, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    print("CRYPTO_SUMMARY %d/%d report=%s" % (passed, len(rows), REPORT))
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
