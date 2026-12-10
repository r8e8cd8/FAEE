"""E14.2 错误分类法：把流水线失败原因归类为可解释、可行动的结构。

只做分类与建议，不执行任何调用。每类错误带：
- code：稳定机器可读码
- category：所属阶段域
- severity：blocked（能力不可达）/ failed（执行/环境失败）
- remediation：下一步建议（不做则写明为何不做）
- evidence_refs：该类错误应引用的证据

三态能力标注沿用 verified / limited / untested，不新造状态。
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict, List

ERROR_CLASSES: Dict[str, Dict[str, str]] = {
    # Environment（阶段 01）
    "DEVICE_OFFLINE": {
        "category": "environment", "severity": "failed",
        "remediation": "用 adb 连接设备，或用 --serial 指定目标设备后重试。",
    },
    "FINGERPRINT_MISMATCH": {
        "category": "environment", "severity": "failed",
        "remediation": "二进制已变更；重新 llvm-nm 定位偏移并更新 profile 的 applies_to/evidence，禁止复用旧偏移。",
    },
    "ENV_MISMATCH": {
        "category": "environment", "severity": "failed",
        "remediation": "实测 Android/ABI/设备与 profile 不符；选择正确的 profile 或补充新 profile。",
    },
    # Discovery（阶段 02）
    "NO_CANDIDATE": {
        "category": "discovery", "severity": "failed",
        "remediation": "目标 Closure 未在堆中存活（顶层函数未被 tear-off）；换一个堆中存活的目标，或接受此 App 不可调用。",
    },
    "INSTANCE_METHOD_NEEDS_RECEIVER": {
        "category": "discovery", "severity": "blocked",
        "remediation": "快照标识符中存在该名字，但堆中没有可调用 Closure：这是类实例方法，Dart_InvokeClosure 通道需要 receiver 与对象参数；改用地址级 receiver 通道，不伪造对象。",
    },
    # Signature（阶段 03）
    "SIGNATURE_INCOMPLETE": {
        "category": "signature", "severity": "failed",
        "remediation": "未取得 VM 权威 Found: 行或签名为 Null(cid171，AOT 剪枝)；换可解析签名的目标。",
    },
    # Capability（阶段 04）
    "NAMED_ARGUMENTS_UNSUPPORTED": {
        "category": "capability", "severity": "blocked",
        "remediation": "Dart_InvokeClosure 公开 API 无 arg_names；此为 P1 未解决，不改 agent、不伪造参数。",
    },
    "REGEXP_FLAG_UNAUTHORIZED": {
        "category": "capability", "severity": "blocked",
        "remediation": "当前 profile/registry 未授权 FLAG_interpret_irregexp；不要硬编码 BSS 偏移，需先更新 profile 能力声明。",
    },
    "STAGE_NOT_REGISTERED": {
        "category": "capability", "severity": "blocked",
        "remediation": "profile.agent.stages 未登记该 stage；在 profile 中登记并附上证据，不改 agent 二进制。",
    },
    # Execution（阶段 05）
    "AGENT_ABORT_AOT_REGEXP": {
        "category": "execution", "severity": "failed",
        "remediation": "object.cc:9223 UNREACHABLE：函数体构造 RegExp 而 flag 未开；显式 --irregexp（当前二进制已授权）后重试。",
    },
    "AGENT_NONZERO": {
        "category": "execution", "severity": "failed",
        "remediation": "agent 非零退出；查 stdout/stderr 的 abort_reason 与 pass_marks，定位具体 stage 错误。",
    },
    # Decoding（阶段 06）
    "FIELD_UNDECODED": {
        "category": "decoding", "severity": "failed",
        "remediation": "字段未解码：确认 FAEE_DUMP 已开；若按名读取被 AOT 字典剪枝，改走只读内存布局路径（readonly_field_decode）。",
    },
    # Validation（阶段 07）
    "SEMANTIC_MISMATCH": {
        "category": "validation", "severity": "failed",
        "remediation": "字段与源码推导预期不符；检查解码偏移或目标函数语义，不事后编造预期。",
    },
    "NO_EXPECTATION": {
        "category": "validation", "severity": "blocked",
        "remediation": "该输入无源码推导预期；先在 validation.semantic.EXPECTATIONS 登记预期再验证。",
    },
}


@dataclass(frozen=True)
class ClassifiedError:
    code: str
    category: str
    severity: str
    detail: str
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)


def classify(code: str, detail: str) -> ClassifiedError:
    """按稳定 code 生成分类结果。未知 code 不猜测，标记为 unclassified。"""
    meta = ERROR_CLASSES.get(code)
    if meta is None:
        return ClassifiedError(
            code=code, category="unclassified", severity="failed",
            detail=detail, remediation="未知错误码，人工分析后登记到 ERROR_CLASSES。",
        )
    return ClassifiedError(
        code=code, category=meta["category"], severity=meta["severity"],
        detail=detail, remediation=meta["remediation"],
    )


def classify_blockers(blockers: List[ClassifiedError]) -> List[dict]:
    return [b.to_dict() for b in blockers]
