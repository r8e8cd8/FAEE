#!/usr/bin/env python3
"""flutter-aot-inspector 统一 CLI 入口。"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from agent.bridge import AgentBridge  # noqa: E402
from common.logging import EventLogger  # noqa: E402
from host.device import DeviceHost  # noqa: E402
from runtime.detect import EnvironmentDetector  # noqa: E402
from runtime.profile import ProfileError, ProfileLoader  # noqa: E402
from validation.regression import RegressionRunner  # noqa: E402


def _load(profile_id: str, logger: EventLogger):
    loader = ProfileLoader(ROOT / "profiles", logger=logger)
    return loader.load(profile_id)


def cmd_profiles(args, logger):
    loader = ProfileLoader(ROOT / "profiles", logger=logger)
    ids = loader.list_profiles()
    if not args.profile_id:
        print("可用 profile:")
        for pid in ids:
            print(f"  - {pid}")
        return 0
    if args.profile_id not in ids:
        print(f"未知 profile: {args.profile_id}", file=sys.stderr)
        return 2
    p = _load(args.profile_id, logger)
    print(p.summary())
    if args.json:
        print(json.dumps(p.data, ensure_ascii=False, indent=2))
    return 0


def cmd_capabilities(args, logger):
    path = ROOT / "config" / "capability_registry.json"
    with open(path, encoding="utf-8") as f:
        reg = json.load(f)
    caps = reg["capabilities"]
    if args.status:
        caps = {k: v for k, v in caps.items() if v["status"] == args.status}
    print(f"{'能力':<32} {'状态':<12} 证据 / 原因")
    print("-" * 100)
    for name, entry in caps.items():
        ev = ", ".join(f"{e['experiment']}@{e['commit']}" for e in entry["evidence"])
        print(f"{name:<32} {entry['status']:<12} {ev}")
        if args.verbose:
            print(f"{'':<44}原因: {entry['reason']}")
            if entry.get("constraint"):
                print(f"{'':<44}边界: {entry['constraint']}")
    return 0


def cmd_regress(args, logger):
    p = _load(args.profile, logger)
    host = DeviceHost(serial=args.serial, logger=logger)
    if not host.online():
        print("设备不在线，无法回归", file=sys.stderr)
        return 2
    runner = RegressionRunner(AgentBridge(host, p, logger), logger)
    r = runner.run_all()
    print(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
    return 0 if r.ok else 1


def cmd_verify(args, logger):
    p = _load(args.profile, logger)
    host = DeviceHost(serial=args.serial, logger=logger)
    r = EnvironmentDetector(host, p, logger).verify(check_binaries=not args.no_binaries)
    print(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
    return 0 if r.ok else 1


def cmd_run(args, logger):
    p = _load(args.profile, logger)
    host = DeviceHost(serial=args.serial, logger=logger)
    if not host.online():
        print("设备不在线，无法执行", file=sys.stderr)
        return 2
    from execution.pipeline import ExecutionPipeline
    pipe = ExecutionPipeline(p, AgentBridge(host, p, logger), host, logger)
    report = pipe.run(args.function, args.arg, rounds=args.rounds,
                      use_regexp_flag=args.irregexp, validate=args.validate)
    if args.report:
        from validation.evidence_report import write_report
        path = write_report(report, args.report)
        print(f"证据报告已生成: {path}", file=sys.stderr)
    print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
    return 0 if report.get("passed") else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="faee_cli",
                                 description="flutter-aot-inspector 工程化入口")
    ap.add_argument("--json-log", action="store_true", help="结构化 JSON 日志")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("profiles", help="列出/查看环境档案")
    sp.add_argument("profile_id", nargs="?")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_profiles)

    sp = sub.add_parser("capabilities", help="查看能力注册表")
    sp.add_argument("--status", choices=["verified", "limited", "unsupported", "untested"])
    sp.add_argument("-v", "--verbose", action="store_true")
    sp.set_defaults(func=cmd_capabilities)

    sp = sub.add_parser("verify", help="实测环境与 profile 对照")
    sp.add_argument("--profile", default="localsend-arm64")
    sp.add_argument("--serial")
    sp.add_argument("--no-binaries", action="store_true")
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("regress", help="四路基线回归")
    sp.add_argument("--profile", default="localsend-arm64")
    sp.add_argument("--serial")
    sp.set_defaults(func=cmd_regress)

    sp = sub.add_parser("run", help="走一遍执行流水线")
    sp.add_argument("function", help="目标函数名子串")
    sp.add_argument("arg", nargs="*", help="参数，如 s:xxx / i:7 / n:1")
    sp.add_argument("--profile", default="localsend-arm64")
    sp.add_argument("--serial")
    sp.add_argument("--rounds", type=int, default=1)
    sp.add_argument("--irregexp", action="store_true", help="显式开启 FAEE_IRREGEXP=1")
    sp.add_argument("--validate", action="store_true", help="按 E13 源码预期做语义验证")
    sp.add_argument("--report", help="把证据报告落盘为 Markdown（如 reports/e14_run.md）")
    sp.set_defaults(func=cmd_run)

    args = ap.parse_args(argv)
    # 日志走 stderr，保证 stdout 的 JSON 可被管道直接解析
    logger = EventLogger(component="faee_cli", json_mode=args.json_log, stream=sys.stderr)
    try:
        return args.func(args, logger)
    except (ProfileError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"配置错误: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
