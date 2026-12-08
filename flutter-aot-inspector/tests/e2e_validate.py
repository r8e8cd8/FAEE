#!/usr/bin/env python3
"""端到端验证：通过工程流水线跑多组输入，逐字段对照 LocalSend 源码预期。

用法：python tests/e2e_validate.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.bridge import AgentBridge  # noqa: E402
from common.logging import EventLogger  # noqa: E402
from execution.pipeline import ExecutionPipeline  # noqa: E402
from host.device import DeviceHost  # noqa: E402
from runtime.profile import ProfileLoader  # noqa: E402
from validation.semantic import EXPECTATIONS  # noqa: E402

ENTRIES = list(EXPECTATIONS.keys())


def main() -> int:
    logger = EventLogger(component="e2e", stream=sys.stderr)
    profile = ProfileLoader(ROOT / "profiles", logger=logger).load("localsend-arm64")
    host = DeviceHost(logger=logger)
    if not host.online():
        print("设备不在线", file=sys.stderr)
        return 2
    pipe = ExecutionPipeline(profile, AgentBridge(host, profile, logger), host, logger)

    results = []
    for entry in ENTRIES:
        report = pipe.run("_parseEntry", [f"s:{entry}"],
                          use_regexp_flag=True, validate=True)
        step = report["steps"].get("validate", {})
        data = step.get("data", {})
        results.append({
            "entry": entry,
            "passed": report.get("passed", False),
            "steps": {k: v["status"] for k, v in report["steps"].items()},
            "expected": data.get("expected"),
            "actual": data.get("actual"),
            "mismatches": data.get("mismatches", []),
        })
        print(f"{'PASS' if report.get('passed') else 'FAIL'} | {entry} | "
              f"{data.get('expected', {}).get('category_name')} | "
              f"text={data.get('actual', {}).get('text')!r}", flush=True)

    failed = [r["entry"] for r in results if not r["passed"]]
    out = ROOT / "e2e_validation_report.json"
    out.write_text(json.dumps({"total": len(results), "failed": failed,
                               "results": results}, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    print(f"\n总计 {len(results)} 组，失败 {len(failed)} 组。报告: {out}")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
