"""统一测试入口：汇总离线自检 + 端到端验证，输出结构化通过率。

- 离线自检（test_smoke）：不依赖设备，随时可跑。
- 端到端（e2e_validate）：需设备在线，跑 9 组源码语义用例。
任一失败返回非 0，供 CI / 发布门禁使用。
"""
from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path
from typing import Dict

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def run_smoke() -> Dict:
    """用 unittest 加载器跑 tests/test_smoke.py，统计结构化结果。"""
    loader = unittest.TestLoader()
    stream = io.StringIO()
    # discover 阶段会 import 测试模块并构造 profile，其 logger 打到 stdout；
    # 一并重定向，保证 CLI 的 stdout 只有最终 JSON。
    with contextlib.redirect_stdout(stream):
        suite = loader.discover(str(ROOT / "tests"), pattern="test_smoke.py")
        result = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
    return {
        "suite": "offline_smoke",
        "total": result.testsRun,
        "passed": result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped),
        "failed": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "ok": result.wasSuccessful(),
        "details": stream.getvalue()[-2000:],
    }


def run_sandbox() -> Dict:
    """sandbox 离线回归（dump 解析/decode/stage 注入；装了 unicorn 且有本地 libapp.so
    时额外跑真实机器码重放，否则显式 skip）。"""
    loader = unittest.TestLoader()
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        suite = loader.discover(str(ROOT / "tests"), pattern="test_sandbox.py")
        result = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
    return {
        "suite": "offline_sandbox",
        "total": result.testsRun,
        "passed": result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped),
        "failed": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "ok": result.wasSuccessful(),
        "details": stream.getvalue()[-2000:],
    }


def run_e2e() -> Dict:
    """跑端到端 9 组（需设备在线）。复用 e2e_validate 的逻辑。"""
    from agent.bridge import AgentBridge
    from common.logging import EventLogger
    from execution.pipeline import ExecutionPipeline
    from host.device import DeviceHost
    from runtime.profile import ProfileLoader
    from validation.semantic import EXPECTATIONS

    logger = EventLogger(component="test-e2e", stream=sys.stderr)
    profile = ProfileLoader(ROOT / "profiles", logger=logger).load("localsend-arm64")
    host = DeviceHost(logger=logger)
    if not host.online():
        return {"suite": "e2e", "ok": False, "error": "设备不在线", "skipped": True}
    pipe = ExecutionPipeline(profile, AgentBridge(host, profile, logger), host, logger)
    results = []
    for entry in EXPECTATIONS:
        report = pipe.run("_parseEntry", [f"s:{entry}"],
                          use_regexp_flag=True, validate=True)
        results.append({"entry": entry, "passed": bool(report.get("passed"))})
    failed = [r["entry"] for r in results if not r["passed"]]
    return {
        "suite": "e2e",
        "total": len(results),
        "passed": len(results) - len(failed),
        "failed": len(failed),
        "failed_entries": failed,
        "ok": not failed,
    }


def run_all(include_e2e: bool = False) -> Dict:
    suites = [run_smoke(), run_sandbox()]
    if include_e2e:
        suites.append(run_e2e())
    total = sum(s.get("total", 0) for s in suites)
    passed = sum(s.get("passed", 0) for s in suites)
    skipped = sum(s.get("skipped", 0) for s in suites)
    return {
        "suites": suites,
        "total": total,
        "passed": passed,
        "skipped": skipped,
        "ok": all(s.get("ok", False) for s in suites),
    }
