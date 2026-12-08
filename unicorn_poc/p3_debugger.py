#!/usr/bin/env python3
"""P3 调试器能力验证：条件断点 / 逐指令 Trace / 调用记录 / 改寄存器继续 / 重置。

在 identityHashCode（真机入口 0x23e0d8）上验证，不依赖设备。
"""
from __future__ import annotations
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fae_engine import Engine, STACK_INIT  # noqa: E402

ENTRY = 0x23E0D8
INNER = 0x23E080
DISPATCH_TARGET = 0x692E84


def run_case(en, cond, mutate_x1=False):
    ctx = en.context
    obj = ctx.alloc_object({0: (94 << 12) | 0x123, 2: 6, 4: 0x63626100})
    ctx.set_arg_slot(0, obj)
    ctx.set_dispatch(94 + 0x592C, DISPATCH_TARGET)
    ctx.set_pp(0x40, 0)
    en.debugger.enable_trace(True)
    bps = {
        ENTRY: {"label": "entry", "cond": "x15==%s" % hex(STACK_INIT)},
        INNER: {"label": "inner.cond", "cond": cond},
    }
    r = en.call(ENTRY, bps)
    if mutate_x1:
        en.debugger.set_reg("x1", 0x1234)
    reason = en.run_to_return()
    return {
        "call_reason": r["reason"], "run_reason": reason,
        "x0": hex(en.debugger.reg("x0")),
        "hits": {hex(k): len(v) for k, v in en.debugger.hits.items()},
        "trace": en.debugger.trace,
        "inst_count": len(en.debugger.inst_trace),
        "calls": en.debugger.call_trace,
        "error": en.debugger.error,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/p3_out")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    en = Engine(args.libapp)
    # 条件命中：inner 处 x29 = STACK_INIT-0x10
    hit = run_case(en, "x29==%s" % hex(STACK_INIT - 0x10), mutate_x1=True)

    # 条件不命中：不应在 inner 停下，直接跑到返回
    en.reset()
    miss = run_case(en, "x29==0x1234")

    # 重置后可再次执行
    en.reset()
    again = run_case(en, "x29==%s" % hex(STACK_INIT - 0x10))

    checks = {
        "conditional_hit": hit["hits"].get(hex(INNER), 0) == 1,
        "conditional_miss": miss["hits"].get(hex(INNER), 0) == 0,
        "register_mutate_continue": hit["x0"] == "0x2" and hit["run_reason"] == "returned",
        "instruction_trace_recorded": hit["inst_count"] > 10,
        "call_trace_recorded": any(c["kind"] == "bl" for c in hit["calls"]) and
                               any(c["kind"] == "blr" for c in hit["calls"]),
        "reset_reusable": again["x0"] == "0x2" and again["run_reason"] == "returned",
        "no_errors": all(c["error"] is None for c in (hit, miss, again)),
    }
    report = {
        "experiment": "P3: 条件断点 / Trace / 调用记录 / 改寄存器 / 重置",
        "target": "identityHashCode@0x23e0d8（真机入口）",
        "hit_case": hit, "miss_case": miss, "reset_case": again,
        "checks": checks, "passed": all(checks.values()),
        "limits": [
            "条件表达式仅支持 xN/pc 与常量或寄存器比较（== != < <= > >=）",
            "Trace 为 ARM64 指令与寄存器快照，不是 Dart 变量",
            "调用记录来自 bl/blr 指令识别，间接调用目标按寄存器快照解释",
        ],
    }
    out = os.path.join(args.out, "p3_report.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("PASS" if report["passed"] else "FAIL")
    for k, v in checks.items():
        print(" ", k, "ok" if v else "FAIL")
    print("  inst_trace:", hit["inst_count"], "calls:", len(hit["calls"]))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
