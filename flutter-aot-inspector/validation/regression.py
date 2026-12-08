"""四路基线回归：E6 / E8.1 / E9.1 / E11（flag 默认关闭）。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List

from agent.bridge import AgentBridge
from common.logging import EventLogger, get_logger
from common.result import ExecutionResult

CASES: List["RegressionCase"] = []


@dataclass(frozen=True)
class RegressionCase:
    id: str
    stage: str
    args: tuple
    expect_token: str
    evidence: str


CASES.extend([
    RegressionCase("E6", "e6", (), "E6-PASS", "4b4ac8e"),
    RegressionCase("E8.1", "e81", (), "E8.1-PASS", "b08644e"),
    RegressionCase("E9.1", "e9base", ("dart:core", "identityHashCode", "i:7"), "81207", "47b0534"),
    RegressionCase("E11", "e9invoke", ("canonicalizedLocale", "n:1", "s:EN_us"), "EN_US", "c56f341"),
])


class RegressionRunner:
    def __init__(self, bridge: AgentBridge, logger: EventLogger | None = None):
        self.bridge = bridge
        self.logger = logger or get_logger("validation.regression")

    def run_case(self, case: RegressionCase) -> ExecutionResult:
        raw = self.bridge.run_stage(case.stage, *case.args)
        r = ExecutionResult(stage=f"regress.{case.id}")
        out = raw.data.get("stdout", "") + raw.data.get("stderr", "")
        r.data = {
            "expect_token": case.expect_token,
            "found": case.expect_token in out,
            "returncode": raw.data.get("returncode"),
        }
        r.evidence = [f"{case.id}@{case.evidence}"]
        r.duration_ms = raw.duration_ms
        if not raw.ok:
            r.status = "failed"
            r.errors = list(raw.errors)
        elif not r.data["found"]:
            r.status = "failed"
            r.errors = [f"未找到期望标记 {case.expect_token!r}"]
        else:
            r.status = "ok"
        return r

    def run_all(self) -> ExecutionResult:
        results = {}
        for case in CASES:
            results[case.id] = self.run_case(case).to_dict()
        failed = [k for k, v in results.items() if v["status"] != "ok"]
        r = ExecutionResult(stage="regress.all")
        r.data = {"cases": results, "failed": failed}
        r.status = "failed" if failed else "ok"
        r.errors = [f"{k} 回归失败" for k in failed]
        for case in CASES:
            r.add_evidence(f"{case.id}@{case.evidence}")
        return r
