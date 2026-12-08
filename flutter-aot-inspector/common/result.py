"""统一结果模型：任何一步失败都能明确「谁失败、依据什么、在哪份日志」。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

STATUS_OK = "ok"
STATUS_FAILED = "failed"
STATUS_SKIPPED = "skipped"
VALID_STATUSES = (STATUS_OK, STATUS_FAILED, STATUS_SKIPPED)


@dataclass
class ExecutionResult:
    stage: str
    status: str = STATUS_OK
    data: Dict[str, Any] = field(default_factory=dict)
    evidence: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    duration_ms: int = 0

    def __post_init__(self):
        if self.status not in VALID_STATUSES:
            raise ValueError(f"invalid status: {self.status}")

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK

    def add_evidence(self, ref: str) -> "ExecutionResult":
        if ref and ref not in self.evidence:
            self.evidence.append(ref)
        return self

    def error(self, message: str) -> "ExecutionResult":
        self.errors.append(message)
        self.status = STATUS_FAILED
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage": self.stage,
            "status": self.status,
            "data": self.data,
            "evidence": self.evidence,
            "errors": self.errors,
            "duration_ms": self.duration_ms,
        }

    def summary(self) -> str:
        mark = "OK" if self.ok else "FAIL"
        suffix = f" errors={self.errors}" if self.errors else ""
        ev = f" evidence={','.join(self.evidence)}" if self.evidence else ""
        return f"[{mark}] {self.stage}{suffix}{ev}"

    @staticmethod
    def failure(stage: str, message: str, evidence: List[str] | None = None) -> "ExecutionResult":
        return ExecutionResult(
            stage=stage,
            status=STATUS_FAILED,
            errors=[message],
            evidence=list(evidence or []),
        )

    @staticmethod
    def skipped(stage: str, reason: str) -> "ExecutionResult":
        return ExecutionResult(
            stage=stage,
            status=STATUS_SKIPPED,
            data={"reason": reason},
        )
