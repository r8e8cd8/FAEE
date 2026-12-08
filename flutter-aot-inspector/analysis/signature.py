"""签名与调用条件分析。只做判断，不执行函数。"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict

from agent.bridge import AgentBridge
from common.logging import EventLogger, get_logger
from common.result import ExecutionResult
from discovery.scanner import Candidate


@dataclass
class Signature:
    name: str
    value: int            # 值参数个数 = fixed - implicit
    named: int
    fixed: int
    opt: int
    tparam: int
    ptcid: int
    prag: int
    authoritative: str | None = None   # VM 权威 Found: 行（若已探测）

    @classmethod
    def from_candidate(cls, c: Candidate, authoritative: str | None = None) -> "Signature":
        return cls(name=c.name, value=c.value, named=c.named, fixed=c.fixed,
                   opt=c.opt, tparam=c.tparam, ptcid=c.ptcid, prag=c.prag,
                   authoritative=authoritative)

    def call_conditions(self) -> Dict[str, object]:
        """返回调用条件判断，明确区分「可达」与「不可达」及原因。"""
        positional_ok = self.named == 0
        conditions = {
            "positional_arguments": "ok" if positional_ok else "blocked",
            "named_arguments": "unsupported" if self.named > 0 else "not_needed",
            "value_params": self.value,
            "reason": (
                "无命名参数，可通过 Dart_InvokeClosure 传位置参数"
                if positional_ok else
                f"含 {self.named} 个命名参数；Dart_InvokeClosure 无 arg_names，"
                "公开 API 不可达（P1 未解决）"
            ),
        }
        if self.value == 0:
            conditions["positional_arguments"] = "ok_zero_arg"
            conditions["reason"] += "；零值参数（仅隐式 receiver）"
        return conditions

    def to_dict(self) -> dict:
        return {
            "name": self.name, "value": self.value, "named": self.named,
            "fixed": self.fixed, "opt": self.opt, "tparam": self.tparam,
            "ptcid": self.ptcid, "prag": self.prag,
            "authoritative": self.authoritative,
            "conditions": self.call_conditions(),
        }


class SignatureAnalyzer:
    def __init__(self, bridge: AgentBridge, logger: EventLogger | None = None):
        self.bridge = bridge
        self.logger = logger or get_logger("analysis.signature")

    def authoritative(self, name_substr: str, timeout: int = 120) -> str | None:
        """用 e9invoke 的 n:0 探测拿到 VM 权威 Found: 行（只读探测）。"""
        raw = self.bridge.run_stage("e9invoke", name_substr, "n:0", timeout=timeout)
        output = raw.data.get("stdout", "") + raw.data.get("stderr", "")
        return AgentBridge.parse_found_signature(output)

    def analyze(self, candidate: Candidate, probe: bool = True) -> ExecutionResult:
        auth = self.authoritative(candidate.name) if probe else None
        sig = Signature.from_candidate(candidate, auth)
        r = ExecutionResult(stage="analysis.signature")
        r.data = sig.to_dict()
        r.add_evidence("E10")
        if auth:
            r.add_evidence("VM-Found")
        self.logger.info("签名分析完成", fn=candidate.label,
                         value=sig.value, named=sig.named,
                         reachable=sig.call_conditions()["positional_arguments"])
        return r
