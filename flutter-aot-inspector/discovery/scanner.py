"""候选函数发现：解析 e10sig 精确签名输出，产出候选清单。

只读发现，不判断调用资格（那是 analysis 层的事）。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List

from agent.bridge import AgentBridge
from common.logging import EventLogger, get_logger
from common.result import ExecutionResult

# [E10.1]   _unsupportedUriBase@0150898   0  1  1  0  0  0  1  90  0  ?
_SIG_LINE = re.compile(
    r"\[E10\.1\]\s+(\S+?)@([0-9a-fA-F]+)\s+"
    r"(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)"
)


@dataclass
class Candidate:
    name: str
    fn: str
    tparam: int
    impl: int
    fixed: int
    opt: int
    named: int
    value: int
    ntype: int
    ptcid: int
    prag: int
    lib: str

    @property
    def label(self) -> str:
        return f"{self.name}@{self.fn}"

    def to_dict(self) -> dict:
        return {
            "name": self.name, "fn": self.fn, "tparam": self.tparam,
            "impl": self.impl, "fixed": self.fixed, "opt": self.opt,
            "named": self.named, "value": self.value, "ntype": self.ntype,
            "ptcid": self.ptcid, "prag": self.prag, "lib": self.lib,
        }


class CandidateScanner:
    def __init__(self, bridge: AgentBridge, logger: EventLogger | None = None):
        self.bridge = bridge
        self.logger = logger or get_logger("discovery.scanner")

    def scan(self, name_filter: str = "", lib_filter: str = "",
             timeout: int = 180) -> ExecutionResult:
        args = [a for a in (name_filter, lib_filter) if a]
        raw = self.bridge.run_stage("e10sig", *args, timeout=timeout)
        result = ExecutionResult(stage="discovery.scan",
                                 status=raw.status,
                                 errors=list(raw.errors),
                                 evidence=list(raw.evidence))
        result.data = {"name_filter": name_filter, "lib_filter": lib_filter}

        output = raw.data.get("stdout", "") + raw.data.get("stderr", "")
        candidates: List[Candidate] = []
        for m in _SIG_LINE.finditer(output):
            candidates.append(Candidate(
                name=m.group(1), fn=m.group(2),
                tparam=int(m.group(3)), impl=int(m.group(4)),
                fixed=int(m.group(5)), opt=int(m.group(6)),
                named=int(m.group(7)), value=int(m.group(8)),
                ntype=int(m.group(9)), ptcid=int(m.group(10)),
                prag=int(m.group(11)), lib=m.group(12),
            ))
        result.data["candidates"] = [c.to_dict() for c in candidates]
        result.data["count"] = len(candidates)
        result.add_evidence("E10")
        if not candidates and raw.ok:
            result.data["note"] = "e10sig 执行成功但未解析到候选（检查过滤条件）"
        self.logger.info("候选扫描完成", count=len(candidates),
                         name_filter=name_filter or "*")
        return result
