"""字段级业务语义验证：预期来自 LocalSend 源码逻辑独立推导（E13）。

不是「指针不同就算通过」——必须逐字段与源码预期对应。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict

from common.logging import EventLogger, get_logger
from common.result import ExecutionResult

CATEGORY = {0: "feature", 1: "security", 2: "performance", 3: "fix", 4: "other"}


@dataclass(frozen=True)
class Expected:
    entry: str
    category: int
    scopes: tuple
    breaking: int
    text: str


# 逐条按 util/changelog.dart:44-62 + model/changelog.dart:3 推导
EXPECTATIONS: Dict[str, Expected] = {
    "feat: add dark mode": Expected("feat: add dark mode", 0, (), 0, "add dark mode"),
    "fix: crash": Expected("fix: crash", 3, (), 0, "crash"),
    "security: urgent": Expected("security: urgent", 1, (), 0, "urgent"),
    "random text": Expected("random text", 4, (), 0, "random text"),
    "feat(ui)!: breaking change": Expected("feat(ui)!: breaking change", 0, ("ui",), 1, "breaking change"),
    "fix(android, ios): mobile crash": Expected("fix(android, ios): mobile crash", 3, ("android", "ios"), 0, "mobile crash"),
    "perf: speed up": Expected("perf: speed up", 2, (), 0, "speed up"),
    "i18n: translate": Expected("i18n: translate", 0, ("i18n",), 0, "translate"),
    "docs: update readme": Expected("docs: update readme", 4, (), 0, "docs: update readme"),
}


class SemanticValidator:
    def __init__(self, logger: EventLogger | None = None):
        self.logger = logger or get_logger("validation.semantic")

    @staticmethod
    def expected_for(entry: str) -> Expected | None:
        return EXPECTATIONS.get(entry)

    def validate(self, entry: str, actual: Dict[str, object]) -> ExecutionResult:
        r = ExecutionResult(stage="validation.semantic")
        exp = self.expected_for(entry)
        r.data["entry"] = entry
        if exp is None:
            return ExecutionResult.skipped(
                "validation.semantic",
                f"'{entry}' 无源码推导预期（只允许已登记用例，不事后编造预期）",
            )
        r.data["expected"] = {
            "category": exp.category, "category_name": CATEGORY.get(exp.category),
            "scopes": list(exp.scopes), "breaking": exp.breaking, "text": exp.text,
        }
        r.data["actual"] = actual
        mismatches = []

        checks = [
            ("category", exp.category, actual.get("category")),
            ("breaking", exp.breaking, actual.get("breaking")),
            ("text", exp.text, actual.get("text")),
            ("scopes", list(exp.scopes), actual.get("scopes_items", actual.get("scopes"))),
        ]
        for field, want, got in checks:
            if got is None:
                mismatches.append(f"{field}: 未解码（actual=None）")
            elif field == "scopes":
                if list(got) != list(want):
                    mismatches.append(f"{field}: want={want} got={got}")
            elif got != want:
                mismatches.append(f"{field}: want={want!r} got={got!r}")

        r.data["mismatches"] = mismatches
        r.status = "failed" if mismatches else "ok"
        r.errors = mismatches
        r.add_evidence("E13")
        r.add_evidence("66fd151")
        return r

    def validate_all(self, actual_by_entry: Dict[str, Dict[str, object]]) -> ExecutionResult:
        """批量验证一组输入。"""
        r = ExecutionResult(stage="validation.semantic.batch")
        results = {}
        for entry, fields in actual_by_entry.items():
            one = self.validate(entry, fields)
            results[entry] = one.to_dict()
        failed = [k for k, v in results.items() if v["status"] == "failed"]
        skipped = [k for k, v in results.items() if v["status"] == "skipped"]
        r.data = {"results": results, "failed": failed, "skipped": skipped,
                  "total": len(results)}
        r.status = "failed" if failed else "ok"
        r.errors = [f"{k}: 语义不符" for k in failed]
        r.add_evidence("E13")
        return r
