"""Execution Pipeline：十阶段执行流水线（P0 为接口骨架 + 已验证路径封装）。

不假装全自动：E14 才把阶段 3-9 串成一次命令完成的工作流。
"""

from typing import Dict, List

from agent.bridge import AgentBridge
from analysis.signature import SignatureAnalyzer
from common.logging import EventLogger, get_logger
from common.result import ExecutionResult
from discovery.scanner import CandidateScanner
from runtime.detect import EnvironmentDetector

STAGES = [
    "ingest", "identify", "scan", "discover", "parse_signature",
    "check_callable", "invoke", "decode_result", "validate", "report",
]


class ExecutionPipeline:
    def __init__(self, profile, bridge: AgentBridge, host,
                 logger: EventLogger | None = None):
        self.profile = profile
        self.bridge = bridge
        self.host = host
        self.logger = logger or get_logger("execution.pipeline")
        self.scanner = CandidateScanner(bridge, logger)
        self.analyzer = SignatureAnalyzer(bridge, logger)
        self.detector = EnvironmentDetector(host, profile, logger)

    def identify(self) -> ExecutionResult:
        return self.detector.verify(check_binaries=False)

    def discover(self, name_filter: str) -> ExecutionResult:
        r = self.scanner.scan(name_filter=name_filter)
        matches = [c for c in r.data.get("candidates", [])
                   if name_filter in c["name"]]
        r.data["matches"] = matches
        if not matches:
            r.errors.append(f"未找到包含 '{name_filter}' 的堆中 Closure")
            r.status = "failed"
        return r

    def check_callable(self, candidate: dict) -> ExecutionResult:
        r = ExecutionResult(stage="check_callable")
        from discovery.scanner import Candidate
        c = Candidate(**candidate)
        sig = self.analyzer.analyze(c, probe=False)
        r.data = sig.data
        cond = sig.data.get("conditions", {})
        if cond.get("positional_arguments") == "blocked":
            r.errors.append(cond.get("reason", "命名参数不可达"))
            r.status = "failed"
        else:
            r.add_evidence("E10")
        return r

    def invoke(self, name: str, args: List[str], rounds: int = 1,
               use_regexp_flag: bool = False) -> ExecutionResult:
        r = ExecutionResult(stage="invoke")
        # FAEE_DUMP 是只读诊断开关：让 agent 打印 [E13] 字段解码行，不改任何对象
        env_flags = {"FAEE_IRREGEXP": True, "FAEE_DUMP": True} if use_regexp_flag else None
        if rounds == 1:
            raw = self.bridge.run_stage("e9invoke", name, *args,
                                        env_flags=env_flags)
            r.status = raw.status
            r.errors = list(raw.errors)
            r.evidence = list(raw.evidence)
            r.data = raw.data
            r.data["fields"] = AgentBridge.parse_e13_fields(self.output_text(raw))
        else:
            # e13multi：同进程多轮交叉，args 形如 ["s:...", ...]
            raw = self.bridge.run_stage("e13multi", str(rounds), *args,
                                        env_flags=env_flags)
            r.status = raw.status
            r.errors = list(raw.errors)
            r.data = raw.data
        r.add_evidence("E9.3b")
        return r

    @staticmethod
    def output_text(result: ExecutionResult) -> str:
        return result.data.get("stdout", "") + result.data.get("stderr", "")

    def report(self, steps: Dict[str, ExecutionResult]) -> Dict[str, object]:
        report = {
            "profile": self.profile.profile_id,
            "steps": {k: v.to_dict() for k, v in steps.items()},
            "passed": all(v.ok for v in steps.values()),
            "evidence": sorted({e for v in steps.values() for e in v.evidence}),
        }
        return report

    def run(self, name: str, args: List[str] | None = None,
            rounds: int = 1, use_regexp_flag: bool = False,
            validate: bool = False) -> Dict[str, object]:
        """跑一遍已验证路径。任一步失败即停止并在报告中标注。"""
        args = args or []
        steps: Dict[str, ExecutionResult] = {}
        steps["identify"] = self.identify()
        if not steps["identify"].ok:
            return self.report(steps)
        steps["discover"] = self.discover(name)
        if not steps["discover"].ok:
            return self.report(steps)
        matches = steps["discover"].data.get("matches", [])
        steps["discover"].data["selected"] = matches[0]
        steps["check_callable"] = self.check_callable(matches[0])
        if not steps["check_callable"].ok:
            return self.report(steps)
        steps["invoke"] = self.invoke(name, args, rounds, use_regexp_flag)
        if not steps["invoke"].ok:
            return self.report(steps)
        if validate:
            from validation.semantic import SemanticValidator
            payload = args[0].removeprefix("s:") if args and args[0].startswith("s:") else ""
            validator = SemanticValidator()
            steps["validate"] = validator.validate(payload,
                steps["invoke"].data.get("fields", {}))
        return self.report(steps)
