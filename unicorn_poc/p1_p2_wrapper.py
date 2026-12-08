#!/usr/bin/env python3
"""P1/P2 工程化验证：用 fae_engine 调用 BilldDesk main 包装层。

目标函数来自 target_function.json：main=fn003d1ac1@0x6ba69c（真机绑定），
wrapper 只有 9 条指令，唯一 bl 到 body 0x7bf780。body 803 条指令、依赖面大，
本实验把 body 的首两条指令临时替换为 `mov x0,#2; ret` 验证桩，验证：
  - AOT 加载器 + RuntimeContext 能真实执行 main wrapper 机器码；
  - Debugger 能在入口/body/返回后三个点停下并查看寄存器；
  - 单步能推进指令；
  - 返回值经 wrapper 原样带回。

严格边界：这是包装层调用链验证，不是 main body 的业务语义执行。
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import sys

from unicorn import UC_PROT_ALL

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fae_engine import Engine, LOAD_BASE  # noqa: E402

ENTRY = 0x6BA69C
BODY = 0x7BF780
RET_SITE = 0x6BA6B4
STUB = bytes.fromhex("40008052c0035fd6")  # mov x0,#2 ; ret
BPS = {ENTRY: "main.entry", BODY: "body.entry", RET_SITE: "after_body_call"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("libapp")
    ap.add_argument("--target", default="flutter-aot-inspector/target_function.json")
    ap.add_argument("--out", default="unicorn_poc/p1_p2_out")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    target = json.load(open(args.target, encoding="utf-8"))
    assert target["selection"]["chosen"] == "main"

    en = Engine(args.libapp)
    # body 位于 RX 段；临时放开写权限后放验证桩
    target_addr = LOAD_BASE + BODY
    page = target_addr & ~0xFFF
    en.uc.mem_protect(page, 0x1000, UC_PROT_ALL)
    en.uc.mem_write(target_addr, STUB)

    result = en.call(ENTRY, BPS)
    first_stop = {"pc": result["pc"], "x0": result["x0"]}
    stepped = en.debugger.stepi()
    step_info = {"ok": stepped, "pc": hex(en.debugger.reg("pc")),
                 "x15": hex(en.debugger.reg("x15"))}
    reason = en.run_to_return()
    x0 = en.debugger.reg("x0")
    regs = en.debugger.snapshot()

    checks = {
        "entry_breakpoint_hit": len(en.debugger.hits[ENTRY]) >= 1,
        "body_breakpoint_hit": len(en.debugger.hits[BODY]) >= 1,
        "after_body_breakpoint_hit": len(en.debugger.hits[RET_SITE]) >= 1,
        "single_step_advanced": stepped and step_info["pc"] != hex(LOAD_BASE + ENTRY),
        "no_emulation_error": result["error"] is None and en.debugger.error is None,
        "returned_to_park": reason == "returned",
        "return_value_is_stub_2": x0 == 2,
    }
    report = {
        "experiment": "P1/P2: FAE 引擎调用 BilldDesk main 包装层",
        "target": "main@0x6ba69c (真机 e9closure 绑定)",
        "libapp_sha256": hashlib.sha256(open(args.libapp, "rb").read()).hexdigest(),
        "first_stop": first_stop,
        "stepi": step_info,
        "final_regs": regs,
        "run_reason": reason,
        "x0": hex(x0),
        "breakpoints": en.debugger.trace,
        "checks": checks,
        "passed": all(checks.values()),
        "limits": [
            "body 0x7bf780 被替换为 mov x0,#2; ret 验证桩，不验证 main body 业务语义",
            "PP/dispatch 表仍由沙箱显式提供，未做真实快照反序列化",
            "设备离线，未与真机执行结果对照",
        ],
    }
    out = os.path.join(args.out, "p1_p2_report.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("PASS" if report["passed"] else "FAIL", "x0=", report["x0"],
          "bps=", [len(v) for v in en.debugger.hits.values()])
    for k, v in checks.items():
        print(" ", k, "ok" if v else "FAIL")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
