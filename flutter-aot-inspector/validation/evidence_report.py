"""E14.3 证据报告生成：把流水线 report 落盘为可回溯的 Markdown 报告。

只读 report 数据，不执行任何调用。报告内容：
- 总览：profile / passed / 证据汇总
- 7 阶段逐项：状态、输入摘要、输出摘要、错误 + 分类 + remediation、证据
- 字段语义对比（若 validate 阶段运行）
- 原始日志指针（agent 返回的 stdout 存于单阶段报告，不复制大段日志）
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict

from validation.semantic import CATEGORY

STAGE_TITLES = {
    "environment": "01 Environment Detection",
    "discover": "02 Runtime Discovery",
    "signature": "03 Signature Analysis",
    "capability": "04 Capability Check",
    "execute": "05 Execution",
    "decode": "06 Result Decoding",
    "validate": "07 Validation",
}


def _short(value, limit: int = 200) -> str:
    s = str(value)
    return s if len(s) <= limit else s[:limit] + "…"


def _stage_summary(stage: str, data: dict) -> str:
    """每阶段输出摘要，不 dump 大段 stdout。"""
    if stage == "environment":
        m = data.get("measured", {})
        fp = data.get("fingerprints", {})
        parts = [f"device={m.get('model')}", f"api={m.get('android_api')}",
                 f"abi={m.get('abi')}"]
        for name, info in fp.items():
            parts.append(f"{name}:match={info.get('match')}")
        return ", ".join(parts)
    if stage == "discover":
        sel = data.get("selected") or {}
        return f"候选数={len(data.get('candidates', []))}, 选中={sel.get('name', '-')}@{sel.get('fn', '-')}"
    if stage == "signature":
        return (f"name={data.get('name')}, value={data.get('value')}, "
                f"named={data.get('named')}, authoritative={data.get('authoritative')}")
    if stage == "capability":
        return f"callable={data.get('callable')}, checks={data.get('checks')}"
    if stage == "execute":
        return (f"returncode={data.get('returncode')}, "
                f"pass_marks={data.get('pass_marks')}, "
                f"abort_reason={data.get('abort_reason', '-')}, "
                f"command={_short(data.get('command', ''), 120)}")
    if stage == "decode":
        return f"fields={data.get('fields')}"
    if stage == "validate":
        return (f"entry={data.get('entry')}, mismatches={data.get('mismatches')}, "
                f"expected={_short(data.get('expected'), 160)}")
    return _short(data, 160)


def render_markdown(report: dict) -> str:
    lines: list[str] = []
    lines.append("# FAEE 执行证据报告")
    lines.append("")
    lines.append(f"- profile: `{report.get('profile')}`")
    lines.append(f"- passed: **{report.get('passed')}**")
    ev = report.get("evidence", [])
    lines.append(f"- 证据汇总（{len(ev)}）: {', '.join(f'`{e}`' for e in ev) or '无'}")
    lines.append("")

    lines.append("## 阶段状态")
    lines.append("")
    lines.append("| 阶段 | 状态 | 摘要 |")
    lines.append("|---|---|---|")
    for stage in STAGE_TITLES:
        step = report["steps"].get(stage, {})
        lines.append(f"| {STAGE_TITLES[stage]} | {step.get('status', 'missing')} | "
                     f"{_short(_stage_summary(stage, step.get('data', {})), 140)} |")
    lines.append("")

    for stage, title in STAGE_TITLES.items():
        step = report["steps"].get(stage, {})
        lines.append(f"## {title}")
        lines.append("")
        lines.append(f"- status: **{step.get('status', 'missing')}**")
        lines.append(f"- duration_ms: {step.get('duration_ms', 0)}")
        step_ev = step.get("evidence", [])
        lines.append(f"- evidence: {', '.join(f'`{e}`' for e in step_ev) or '无'}")
        errors = step.get("errors", [])
        if errors:
            lines.append("- errors:")
            for e in errors:
                lines.append(f"  - {_short(e, 300)}")
        data = step.get("data", {})
        ce = data.get("classified_error")
        if ce:
            lines.append(f"- 分类错误: `{ce.get('code')}` / {ce.get('category')} / {ce.get('severity')}")
            lines.append(f"- 建议: {ce.get('remediation')}")
        cb = data.get("classified_blockers", [])
        for item in cb:
            lines.append(f"- 阻断: `{item.get('code')}` / {item.get('severity')} — {item.get('remediation')}")
        lines.append(f"- 输出摘要: {_stage_summary(stage, data)}")
        lines.append("")

    # 字段语义对比表（若 validate 有 expected/actual）
    val = report["steps"].get("validate", {}).get("data", {})
    if val.get("expected") and val.get("actual"):
        exp, act = val["expected"], val["actual"]
        cat = exp.get("category_name")
        lines.append("## 字段语义对比")
        lines.append("")
        lines.append("| 字段 | 预期 | 实际 |")
        lines.append("|---|---|---|")
        lines.append(f"| category | {cat} ({exp.get('category')}) | {act.get('category')} |")
        lines.append(f"| scopes | {exp.get('scopes')} | {act.get('scopes_items', act.get('scopes'))} |")
        lines.append(f"| breaking | {exp.get('breaking')} | {act.get('breaking')} |")
        lines.append(f"| text | {exp.get('text')!r} | {act.get('text')!r} |")
        lines.append("")

    lines.append("## 证据来源说明")
    lines.append("")
    lines.append("- `E10` / `VM-Found`：来自 e10sig 扫描与 e9invoke n:0 权威签名探测。")
    lines.append("- `E9.3b`：真实 Closure 经 Dart_InvokeClosure 执行（agent 原始 stdout 保留在 05 Execution 报告内）。")
    lines.append("- `E13` / `66fd151`：四字段只读解码与源码语义验证基线。")
    lines.append("- `registry:<cap>=<status>` / `profile:<id>`：能力状态来自 Capability Registry 与 Runtime Profile。")
    lines.append("")
    return "\n".join(lines)


def write_report(report: dict, output_path: str | Path) -> Path:
    """把 report 落盘为 Markdown。目录不存在则创建。"""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(report), encoding="utf-8")
    return path
