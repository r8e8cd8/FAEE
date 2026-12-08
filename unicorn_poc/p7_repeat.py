#!/usr/bin/env python3
"""P7 部分验证：修改输入参数、重复调用、保存/恢复执行上下文。

用 E21 三组真机 dump 对象（含中文 TwoByteString）反复调用 identityHashCode，
dispatch 表项是验证桩 mov x0,#2; ret，因此只验证参数送达 + 对象查看器，
不验证业务语义。
"""
from __future__ import annotations
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fae_engine import Engine  # noqa: E402

ENTRY = 0x23E0D8
DISPATCH_TARGET = 0x692E84


def run_one(en, slots, truth):
    ctx = en.context
    obj = ctx.alloc_object(slots)
    ctx.set_arg_slot(0, obj)
    cid = (slots[0] >> 12) & 0xFFFFF
    ctx.set_dispatch(cid + 0x592C, DISPATCH_TARGET)
    result = en.call(ENTRY, {})
    reason = en.run_to_return()
    viewed = en.viewer.inspect(obj)
    return {
        "truth": truth, "viewed": viewed.get("value"),
        "x0": hex(en.debugger.reg("x0")), "reason": reason,
        "error": en.debugger.error,
        "ok": viewed.get("value") == truth and en.debugger.reg("x0") == 2 and reason == "returned",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("libapp")
    ap.add_argument("--e21", default="unicorn_poc/e21_out/e21_report.json")
    ap.add_argument("--out", default="unicorn_poc/p7_out")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    e21 = json.load(open(args.e21, encoding="utf-8"))
    cases = []
    for c in e21["cases"]:
        d = c["dump"]
        slots = {int(k): (int(v, 16) if isinstance(v, str) else int(v))
                 for k, v in d["slots"].items()}
        cases.append((slots, d["truth"]))

    en = Engine(args.libapp)
    baseline = en.save_context()
    runs = []
    for slots, truth in cases:
        en.restore_context(baseline)
        runs.append(run_one(en, slots, truth))

    # 保存/恢复后重复第一组
    en.restore_context(baseline)
    repeat = run_one(en, cases[0][0], cases[0][1])

    checks = {
        "three_inputs_pass": all(r["ok"] for r in runs),
        "unicode_input_pass": runs[-1]["ok"],
        "context_restore_repeat": repeat["ok"] and repeat["viewed"] == runs[0]["viewed"],
        "no_errors": all(r["error"] is None for r in runs + [repeat]),
    }
    report = {
        "experiment": "P7 部分：改参数重复调用 + 保存/恢复上下文",
        "target": "identityHashCode@0x23e0d8（dispatch 验证桩）",
        "runs": runs, "repeat_after_restore": repeat,
        "checks": checks, "passed": all(checks.values()),
        "limits": [
            "dispatch 表项是验证桩，返回 2 只证明参数送达，不证明业务语义",
            "上下文保存/恢复覆盖栈/THR/dispatch/PP/heap 与寄存器，不含代码段",
            "设备离线，输入对象来自 E21 真机 dump 快照",
        ],
    }
    out = os.path.join(args.out, "p7_report.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("PASS" if report["passed"] else "FAIL")
    for k, v in checks.items():
        print(" ", k, "ok" if v else "FAIL")
    print("  values:", [r["viewed"] for r in runs])
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
