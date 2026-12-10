"""Execution Pipeline：7 阶段端到端执行流水线（E14.1）。

设计要点（用户 E14 定义）：
- 7 个阶段各有独立输入 / 输出 / 错误状态 / 证据记录。
- 任一阶段失败即停止，后续阶段标记 skipped（带阻断原因）。
- 报告 passed 仅当 7 阶段全部 ok；失败绝不输出"看似成功"的结果。
- 阶段 04 真正查 Capability Registry + Profile，不硬编码能力判断。
- 不改 agent、不碰对象内存、不改 faee_host.c。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

from agent.bridge import AgentBridge
from analysis.signature import SignatureAnalyzer
from common.logging import EventLogger, get_logger
from common.result import ExecutionResult, STATUS_FAILED
from discovery.scanner import CandidateScanner
from runtime.detect import EnvironmentDetector

# 7 阶段顺序（对外 contract；report["steps"] 必须齐全这 7 个键）
STAGES = (
    "environment", "discover", "signature", "capability",
    "execute", "decode", "validate",
)

REGISTRY_PATH = Path(__file__).resolve().parent.parent / "config" / "capability_registry.json"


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

    # ------------------------------------------------------------------
    # 阶段 01 Environment Detection
    # ------------------------------------------------------------------
    def stage_environment(self) -> ExecutionResult:
        """输入: profile + 设备；输出: 实测环境 + 指纹比对；错误: 离线/指纹不符。"""
        r = self.detector.verify(check_binaries=True)
        r.stage = "environment"
        return r

    # ------------------------------------------------------------------
    # 阶段 02 Runtime Discovery
    # ------------------------------------------------------------------
    def _lookup_offline_candidate(self, name_filter: str):
        """通用兜底：从脱机反编译候选中查找同名标识符（不判断可调用性）。"""
        if not name_filter:
            return None
        path = Path(__file__).resolve().parents[2] / "extract" / "reverse" / "functions_candidates.json"
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        for item in data.get("likely_function_names", []):
            if name_filter in item.get("name", ""):
                return item
        # 脱机清单还会把类名/方法名放进全量标识符；实例方法常只在这里出现
        for name in data.get("all_snapshot_identifiers", []):
            if name_filter in name:
                return {"name": name, "offsets": [], "regions": ["isolate_data"],
                        "in_isolate_snapshot": True}
        return None

    def stage_discover(self, name_filter: str) -> ExecutionResult:
        """输入: 名字子串；输出: 候选清单 + 选中项；错误: 无匹配。"""
        r = self.scanner.scan(name_filter=name_filter)
        r.stage = "discover"
        matches = [c for c in r.data.get("candidates", [])
                   if name_filter and name_filter in c["name"]]
        r.data["matches"] = matches
        if matches:
            r.data["selected"] = matches[0]
            return r

        offline = self._lookup_offline_candidate(name_filter)
        from validation.error_taxonomy import classify
        if offline:
            offs = ", ".join(hex(int(x)) for x in offline.get("offsets", []))
            detail = (
                f"脱机快照标识符中存在 '{offline['name']}'"
                + (f" @ {offs}" if offs else "")
                + "，但堆中没有可调用 Closure；该目标需要 receiver/对象参数，"
                "不属于 Dart_InvokeClosure 顶层闭包通道。"
            )
            r.data["offline_candidate"] = offline
            r.data["classified_blockers"] = [
                classify("INSTANCE_METHOD_NEEDS_RECEIVER", detail).to_dict()
            ]
            r.error(detail)
        else:
            r.error(f"未找到包含 '{name_filter}' 的堆中 Closure（Runtime Discovery 失败）")
        return r

    # ------------------------------------------------------------------
    # 阶段 03 Signature Analysis
    # ------------------------------------------------------------------
    def stage_signature(self, candidate: dict) -> ExecutionResult:
        """输入: 候选 Closure；输出: Signature + VM 权威 Found 行；错误: 解析失败。"""
        from discovery.scanner import Candidate
        c = Candidate(**{k: candidate[k] for k in Candidate.__dataclass_fields__})
        # probe=True：用 e9invoke n:0 拿 VM 权威 Found: 签名行（只读探测，不执行函数体）
        r = self.analyzer.analyze(c, probe=True)
        r.stage = "signature"
        if not r.data.get("authoritative"):
            r.error(f"{c.label}: 未取得 VM 权威签名行（Found:），签名分析不完整")
        return r

    # ------------------------------------------------------------------
    # 阶段 04 Capability Check（真正查 Registry + Profile）
    # ------------------------------------------------------------------
    def stage_capability(self, signature: dict, want_regexp_flag: bool) -> ExecutionResult:
        """输入: Signature + Registry + Profile；输出: 可调用/原因 + 分类错误；错误: 不可调用。"""
        from validation.error_taxonomy import classify

        r = ExecutionResult(stage="capability")
        caps = self._registry()
        checks: Dict[str, object] = {}
        blockers: List[str] = []
        classified: List[dict] = []

        # 1) 命名参数能力：API 无 arg_names，含命名参数即不可达（P1 未解决）
        named_status = caps.get("named_arguments", {}).get("status", "untested")
        named_count = int(signature.get("named", 0))
        cond = signature.get("conditions", {})
        checks["positional_arguments"] = cond.get("positional_arguments", "untested")
        checks["named_arguments_api"] = named_status
        if named_count > 0 and named_status == "unsupported":
            detail = (f"函数含 {named_count} 个命名参数，named_arguments={named_status}："
                      + caps["named_arguments"].get("reason", "API 不可达"))
            blockers.append(detail)
            classified.append(classify("NAMED_ARGUMENTS_UNSUPPORTED", detail).to_dict())

        # 2) RegExp flag 能力：请求开启但环境未授权则不可调用
        flag_status = caps.get("regexp_interpret_config", {}).get("status", "untested")
        profile_flag = self.profile.capability("regexp_interpret_config")
        checks["regexp_interpret_config"] = flag_status
        checks["profile_regexp_interpret_config"] = profile_flag
        if want_regexp_flag and flag_status not in ("verified", "limited"):
            detail = (f"请求 FAEE_IRREGEXP=1，但 regexp_interpret_config={flag_status}"
                      "（当前环境未授权该 VM flag）")
            blockers.append(detail)
            classified.append(classify("REGEXP_FLAG_UNAUTHORIZED", detail).to_dict())
        if want_regexp_flag and profile_flag not in ("verified", "limited"):
            detail = f"profile 声明 regexp_interpret_config={profile_flag}，不允许开启该 flag"
            blockers.append(detail)
            classified.append(classify("REGEXP_FLAG_UNAUTHORIZED", detail).to_dict())

        # 3) stage 登记检查（与 bridge 的保护一致，不重复硬编码偏移）
        registered = self.profile.data.get("agent", {}).get("stages", {})
        checks["e9invoke_registered"] = "e9invoke" in registered
        if not checks["e9invoke_registered"]:
            detail = "profile.agent.stages 未登记 e9invoke"
            blockers.append(detail)
            classified.append(classify("STAGE_NOT_REGISTERED", detail).to_dict())

        # 4) 只读字段解码能力（供 decode/validate 阶段参考）
        checks["readonly_field_decode"] = caps.get("readonly_field_decode", {}).get("status", "untested")

        r.data = {
            "callable": not blockers,
            "signature_name": signature.get("name"),
            "checks": checks,
            "blockers": blockers,
            "classified_blockers": classified,  # E14.2: 分类 + remediation
        }
        # 证据引用到具体能力条目（V4）
        for cap_name in ("named_arguments", "regexp_interpret_config",
                         "readonly_field_decode", "closure_invoke"):
            if cap_name in caps:
                r.add_evidence(f"registry:{cap_name}={caps[cap_name]['status']}")
        r.add_evidence(f"profile:{self.profile.profile_id}")
        if blockers:
            r.status = STATUS_FAILED
            r.errors = blockers
        return r

    # ------------------------------------------------------------------
    # 阶段 05 Execution（只产出原始结果，不做字段解码）
    # ------------------------------------------------------------------
    def stage_execute(self, name: str, args: List[str], rounds: int,
                      use_regexp_flag: bool) -> ExecutionResult:
        """输入: 候选名 + 实参 + flag 决策；输出: agent 原始结果；错误: 非零退出/abort。"""
        # FAEE_DUMP 是只读诊断开关：让 agent 打印 [E13] 字段解码行，不改任何对象
        env_flags = {"FAEE_IRREGEXP": True, "FAEE_DUMP": True} if use_regexp_flag else None
        if rounds == 1:
            raw = self.bridge.run_stage("e9invoke", name, *args, env_flags=env_flags)
        else:
            raw = self.bridge.run_stage("e13multi", str(rounds), *args, env_flags=env_flags)
        r = ExecutionResult(stage="execute", status=raw.status,
                            errors=list(raw.errors), evidence=list(raw.evidence),
                            data=dict(raw.data), duration_ms=raw.duration_ms)
        # E14.2: agent 失败时给出分类错误码 + remediation
        if not raw.ok:
            from validation.error_taxonomy import classify
            abort = raw.data.get("abort_reason", "")
            if "9223" in abort or "UNREACHABLE" in abort:
                ce = classify("AGENT_ABORT_AOT_REGEXP",
                              abort or (raw.errors[0] if raw.errors else "agent abort"))
            else:
                ce = classify("AGENT_NONZERO",
                              raw.errors[0] if raw.errors else f"agent 退出码 {raw.data.get('returncode')}")
            r.data["classified_error"] = ce.to_dict()
        return r

    # ------------------------------------------------------------------
    # 阶段 06 Result Decoding（独立，从阶段 05 原始输出解码字段）
    # ------------------------------------------------------------------
    def stage_decode(self, execute_result: ExecutionResult) -> ExecutionResult:
        """输入: 阶段 05 原始输出；输出: 四字段；错误: 字段未解码。"""
        r = ExecutionResult(stage="decode")
        output = self.output_text(execute_result)
        fields = AgentBridge.parse_e13_fields(output)
        r.data = {"fields": fields}
        r.add_evidence("E13")
        missing = [k for k in ("category", "scopes", "breaking", "text")
                   if fields.get(k) is None]
        if missing:
            from validation.error_taxonomy import classify
            detail = f"字段未解码: {missing}（可能缺 FAEE_DUMP 或被 AOT 剪枝阻断）"
            r.status = STATUS_FAILED
            r.errors.append(detail)
            r.data["classified_error"] = classify("FIELD_UNDECODED", detail).to_dict()
        return r

    # ------------------------------------------------------------------
    # 阶段 07 Validation（字段级语义对比）
    # ------------------------------------------------------------------
    def stage_validate(self, fields: dict, entry: str) -> ExecutionResult:
        """输入: 解码字段 + 源码预期；输出: passed + 逐字段差异；错误: 语义不符。"""
        from validation.semantic import SemanticValidator
        r = SemanticValidator().validate(entry, fields)
        r.stage = "validate"
        return r

    # ------------------------------------------------------------------
    # 辅助
    # ------------------------------------------------------------------
    def _registry(self) -> dict:
        with open(REGISTRY_PATH, encoding="utf-8") as f:
            return json.load(f)["capabilities"]

    @staticmethod
    def output_text(result: ExecutionResult) -> str:
        return result.data.get("stdout", "") + result.data.get("stderr", "")

    @staticmethod
    def _skipped(stage: str, blocked_by: ExecutionResult) -> ExecutionResult:
        reason = "; ".join(blocked_by.errors) or blocked_by.status
        return ExecutionResult.skipped(
            stage, f"前置阶段 '{blocked_by.stage}' 失败（{reason}）")

    def report(self, steps: Dict[str, ExecutionResult]) -> Dict[str, object]:
        # 保证 7 阶段齐全：缺的补 skipped（防御性，不应发生）
        for stage in STAGES:
            if stage not in steps:
                steps[stage] = ExecutionResult.skipped(stage, "流水线未执行到该阶段")
        return {
            "profile": self.profile.profile_id,
            "steps": {k: steps[k].to_dict() for k in STAGES},
            "passed": all(steps[k].ok for k in STAGES),
            "evidence": sorted({e for v in steps.values() for e in v.evidence}),
        }

    # ------------------------------------------------------------------
    # 编排：严格串联，失败即停 + 后续 skipped
    # ------------------------------------------------------------------
    def run(self, name: str, args: List[str] | None = None,
            rounds: int = 1, use_regexp_flag: bool = False,
            validate: bool = False) -> Dict[str, object]:
        """7 阶段严格串联。任一步失败，后续全部 skipped，passed=false。"""
        args = args or []
        steps: Dict[str, ExecutionResult] = {}

        steps["environment"] = self.stage_environment()
        prev = steps["environment"]
        steps["discover"] = (self.stage_discover(name) if prev.ok
                             else self._skipped("discover", prev))

        prev = steps["discover"]
        if prev.ok:
            steps["signature"] = self.stage_signature(prev.data["selected"])
        else:
            steps["signature"] = self._skipped("signature", prev)

        prev = steps["signature"]
        if prev.ok:
            steps["capability"] = self.stage_capability(prev.data, use_regexp_flag)
        else:
            steps["capability"] = self._skipped("capability", prev)

        prev = steps["capability"]
        if prev.ok:
            steps["execute"] = self.stage_execute(name, args, rounds, use_regexp_flag)
        else:
            steps["execute"] = self._skipped("execute", prev)

        prev = steps["execute"]
        steps["decode"] = (self.stage_decode(prev) if prev.ok
                           else self._skipped("decode", prev))

        prev = steps["decode"]
        if not validate:
            steps["validate"] = ExecutionResult.skipped(
                "validate", "未请求语义验证（--validate 未指定）")
        elif prev.ok:
            entry = args[0].removeprefix("s:") if args and args[0].startswith("s:") else ""
            steps["validate"] = self.stage_validate(prev.data["fields"], entry)
        else:
            steps["validate"] = self._skipped("validate", prev)

        return self.report(steps)
