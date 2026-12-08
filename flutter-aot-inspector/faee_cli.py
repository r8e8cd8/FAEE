#!/usr/bin/env python3
"""flutter-aot-inspector 统一 CLI 入口。"""
from __future__ import annotations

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


def _diagnose_hint(exc: Exception, cmd: str) -> str:
    """把常见异常翻译成用户可读的下一步建议（不臆造证据路径）。"""
    msg = str(exc)
    if "profile 不存在" in msg or "未登记 offset" in msg:
        return "profile 不存在或无效。用 `profiles` 列出可用档案，或用 `profile-build` 生成。"
    if isinstance(exc, FileNotFoundError):
        return f"文件不存在: {msg}。确认路径；profile 可用 `profiles` 命令查看。"
    if isinstance(exc, json.JSONDecodeError):
        return "JSON 解析失败。检查 config/ 或 profiles/ 下对应文件是否被改坏。"
    if "缺少必需偏移" in msg or "未登记 offset" in msg or "applies_to" in msg:
        return ("profile 偏移不完整或适用边界不符。"
                "用 `profile-build` 从 APK 重新生成，勿跨二进制复用偏移。")
    if cmd == "sandbox":
        return ("检查 `adb devices`（设备在线？）；离线复核用 --from-dump；"
                "设备上的 host 不含 e21dump 时加 --deploy 重新部署。")
    if cmd == "verify":
        return "环境核验失败。检查设备 `adb devices` 与 profile 的二进制 SHA-256 是否匹配。"
    return "检查命令参数与 config/、profiles/ 配置；详见 docs/ 与实验记录.md。"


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


def cmd_test(args, logger):
    """统一测试入口：离线自检 + 可选端到端。"""
    from validation.test_runner import run_all
    report = run_all(include_e2e=args.e2e)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


def cmd_profile_build(args, logger):
    """从 APK 自动生成 Runtime Profile。"""
    from runtime import profile_builder
    out = Path(args.out) if args.out else ROOT / "profiles" / f"{args.profile_id}.json"
    if out.exists() and not args.force:
        print(f"profile 已存在: {out}；默认拒绝覆盖，确认重建请加 --force", file=sys.stderr)
        return 1
    try:
        profile = profile_builder.build_profile(
            Path(args.apk), args.profile_id, args.app_name, args.app_version,
            package=args.package, work_dir=Path(args.work_dir),
            symbols_zip=Path(args.symbols_zip) if args.symbols_zip else None,
            nm=args.nm, ndk=args.ndk,
            engine_revision=args.engine_revision,
        )
    except (profile_builder.ProfileBuildError, FileNotFoundError) as exc:
        print(f"画像构建失败: {exc}", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(profile, f, ensure_ascii=False, indent=2)
    print(f"已生成 profile: {out}")
    print(f"Dart {profile['runtime']['dart_vm']} | engine {profile['runtime']['engine_revision'][:12]}")
    print(f"偏移 {len(profile['offsets'])} 项")
    return 0


def _do_deploy(args, logger, smoke: bool = True):
    """部署主体：APK -> profile -> 变体（含扩展 stage）-> 编译 -> 推送 -> 冒烟。

    返回 (退出码, 结构化结果, 设备目录)。sandbox 子命令复用它。"""
    from runtime.deployer import DeployError, Deployer
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    dep = Deployer(work, adb=args.adb, serial=args.serial,
                   clang=args.clang, ndk=args.ndk, nm=args.nm)
    try:
        if args.profile:
            profile_path = Path(args.profile)
            profile_id = profile_path.stem
        else:
            if not all([args.apk, args.profile_id, args.app_name, args.app_version]):
                raise DeployError("自动生成 profile 需 --apk --profile-id --app-name --app-version，或改用 --profile")
            profile_path = dep.build_profile(
                Path(args.apk), args.profile_id, args.app_name, args.app_version,
                package=args.package, symbols_zip=Path(args.symbols_zip) if args.symbols_zip else None,
                nm=args.nm, ndk=args.ndk, force=args.force,
            )
            profile_id = args.profile_id
        variant = dep.build_variant(profile_id, profile_path)
        binary = dep.compile(variant)
        # 从 APK 提取的 so（profile_builder 已放到 work/binaries）
        so_dir = work / "binaries" / "lib" / "arm64-v8a"
        flutter_so = so_dir / "libflutter.so"
        app_so = so_dir / "libapp.so"
        if not flutter_so.exists() or not app_so.exists():
            raise DeployError(f"未找到提取的 so: {so_dir}（使用 --profile 时需 --apk 提供 so）")
        remote_dir = args.remote_dir
        if not remote_dir:
            with open(profile_path, encoding="utf-8") as f:
                pdata = json.load(f)
            remote_dir = pdata["target"].get("host_lib_dir", "/data/local/tmp/faee")
        dep.push(binary, flutter_so, app_so, remote_dir)
        result = dep.result()
        if smoke:
            result["smoke"] = dep.smoke(remote_dir, stage=args.stage)
        print(json.dumps(result, ensure_ascii=False, indent=2), file=sys.stderr)
        return (0 if result["ok"] else 1), result, remote_dir
    except DeployError as exc:
        result = dep.result()
        result["error"] = str(exc)
        print(json.dumps(result, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1, result, ""


def cmd_deploy(args, logger):
    """一键部署：APK -> profile -> 变体 -> 编译 -> 推送 -> e3 冒烟。"""
    code, result, _ = _do_deploy(args, logger)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return code


def cmd_sandbox(args, logger):
    """真机 dump -> 离线 decode -> Unicorn 重放，一条命令闭环（E21/E22 工程化）。"""
    from sandbox.decode import DEFAULT_PROBES
    from sandbox.pipeline import SandboxPipeline

    p = _load(args.profile, logger)
    rt = p.data.get("runtime", {})
    if not rt.get("dart_init_fingerprint_hex") or "vm_Dart_Initialize" not in p.data["offsets"]:
        print(json.dumps({
            "ok": False, "profile": p.profile_id, "passed": False,
            "reason": "该 profile 不含 Dart API 偏移/指纹（手写基线档案），无法生成 host 变体",
            "hint": "先用 `profile-build --apk <app.apk> --profile-id <id> ...` 从 APK 生成完整 profile",
        }, ensure_ascii=False, indent=2), file=sys.stderr)
        return 2

    deploy_fn = None
    work = Path(args.work_dir)
    if args.deploy:
        import types
        profile_path = ROOT / "profiles" / f"{args.profile}.json"
        if not profile_path.exists():
            print(json.dumps({
                "ok": False, "profile": args.profile, "passed": False,
                "reason": f"profile 文件不存在: {profile_path}（--deploy 需要它生成 host 变体）",
                "hint": "先用 `profile-build --apk <app.apk> ...` 生成，或去掉 --deploy 直接用设备上已有 host",
            }, ensure_ascii=False, indent=2), file=sys.stderr)
            return 2
        # _do_deploy 期望 profile 为路径；sandbox 用的是 profile id，这里做映射
        _a = types.SimpleNamespace(**{**vars(args), "profile": str(profile_path)})
        def deploy_fn():
            code, result, _ = _do_deploy(_a, logger, smoke=False)
            result["ok"] = bool(result.get("ok")) and code == 0
            return result

    libapp = args.libapp
    if not libapp:
        cand = work / "binaries" / "lib" / "arm64-v8a" / "libapp.so"
        libapp = str(cand) if cand.exists() else None

    host = DeviceHost(serial=args.serial, logger=logger)
    remote_dir = args.remote_dir or p.data.get("target", {}).get("host_lib_dir", "/data/local/tmp/faee")
    pipe = SandboxPipeline(p, host, logger, out_dir=Path(args.out) if args.out else None)
    report = pipe.run(args.text or None, args.from_dump, libapp,
                      deploy_fn=deploy_fn, remote_dir=remote_dir)
    print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
    summary = " · ".join("%s %s" % (k, v["status"]) for k, v in report["steps"].items())
    print(f"passed: {report['passed']} · {summary}", file=sys.stderr)
    if args.out:
        print(f"产物目录: {args.out}", file=sys.stderr)
    return 0 if report["passed"] else 1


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

    sp = sub.add_parser("test", help="统一测试入口（离线自检；--e2e 加端到端）")
    sp.add_argument("--e2e", action="store_true", help="额外跑端到端 9 组（需设备在线）")
    sp.set_defaults(func=cmd_test)

    sp = sub.add_parser("profile-build", help="从 APK 自动生成 Runtime Profile")
    sp.add_argument("apk", help="Flutter AOT APK 路径")
    sp.add_argument("--profile-id", required=True)
    sp.add_argument("--app-name", required=True)
    sp.add_argument("--app-version", required=True)
    sp.add_argument("--package", default="")
    sp.add_argument("--work-dir", default=str(ROOT.parent / "analysis" / "autobuild"))
    sp.add_argument("--symbols-zip", help="本地符号包（指定则跳过下载）")
    sp.add_argument("--nm", help="llvm-nm 路径（默认自动探测 NDK）")
    sp.add_argument("--ndk", help="NDK 根目录（默认读 ANDROID_NDK_HOME / ANDROID_HOME）")
    sp.add_argument("--engine-revision",
                    help="显式 engine commit（40位hex；仍须通过官方 symbols.zip 验证）")
    sp.add_argument("--out", help="输出 profile 路径")
    sp.add_argument("--force", action="store_true", help="允许覆盖已存在的 profile")
    sp.set_defaults(func=cmd_profile_build)

    sp = sub.add_parser("deploy", help="一键部署 APK 到设备并冒烟")
    sp.add_argument("--apk", help="Flutter AOT APK 路径")
    sp.add_argument("--profile-id", help="profile id（自动生成时用）")
    sp.add_argument("--app-name", help="App 名称（自动生成时用）")
    sp.add_argument("--app-version", help="App 版本（自动生成时用）")
    sp.add_argument("--package", default="")
    sp.add_argument("--profile", help="使用已有 profile json（跳过自动生成）")
    sp.add_argument("--work-dir", default=str(ROOT.parent / "analysis" / "autobuild"))
    sp.add_argument("--symbols-zip", help="本地符号包（指定则跳过下载）")
    sp.add_argument("--nm", help="llvm-nm 路径（默认自动探测 NDK）")
    sp.add_argument("--ndk", help="NDK 根目录（默认读 ANDROID_NDK_HOME / ANDROID_HOME）")
    sp.add_argument("--force", action="store_true", help="允许覆盖已存在的 profile")
    sp.add_argument("--adb", default="adb")
    sp.add_argument("--serial")
    sp.add_argument("--clang", help="NDK clang 路径（默认从 ANDROID_HOME/ndk 自动探测）")
    sp.add_argument("--remote-dir", help="设备目标目录，默认取 profile 的 host_lib_dir")
    sp.add_argument("--stage", default="e3")
    sp.set_defaults(func=cmd_deploy)

    sp = sub.add_parser("sandbox", help="真机 dump -> decode -> Unicorn 重放（E21/E22 闭环）")
    sp.add_argument("text", nargs="*", help="要 dump 的文本（缺省用 3 组内置探针）")
    sp.add_argument("--profile", required=True, help="profile id（须为 profile-build 生成的完整档案）")
    sp.add_argument("--serial")
    sp.add_argument("--from-dump", action="append",
                    help="不连设备，直接用已有 e21dump 日志（可重复）")
    sp.add_argument("--libapp", help="libapp.so 路径（默认取 --work-dir/binaries/lib/arm64-v8a/）")
    sp.add_argument("--deploy", action="store_true", help="先重新部署 host（含 e21dump stage）")
    sp.add_argument("--apk", help="Flutter AOT APK 路径（--deploy 时用）")
    sp.add_argument("--app-name", help="App 名称（--deploy 自动生成 profile 时用）")
    sp.add_argument("--app-version", help="App 版本（--deploy 自动生成 profile 时用）")
    sp.add_argument("--package", default="")
    sp.add_argument("--work-dir", default=str(ROOT.parent / "analysis" / "autobuild"))
    sp.add_argument("--symbols-zip", help="本地符号包（指定则跳过下载）")
    sp.add_argument("--nm", help="llvm-nm 路径（默认自动探测 NDK）")
    sp.add_argument("--ndk", help="NDK 根目录（默认读 ANDROID_NDK_HOME / ANDROID_HOME）")
    sp.add_argument("--force", action="store_true", help="允许覆盖已存在的 profile")
    sp.add_argument("--adb", default="adb")
    sp.add_argument("--clang", help="NDK clang 路径（默认从 ANDROID_HOME/ndk 自动探测）")
    sp.add_argument("--remote-dir", help="设备目标目录，默认取 profile 的 host_lib_dir")
    sp.add_argument("--out", help="产物目录（dump 日志 + sandbox_report.json）")
    sp.set_defaults(func=cmd_sandbox)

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
        # 诊断三要素：原因 + 证据来源 + 下一步建议
        diag = {
            "ok": False,
            "error_type": type(exc).__name__,
            "reason": str(exc),
            "hint": _diagnose_hint(exc, args.cmd),
        }
        print(json.dumps(diag, ensure_ascii=False, indent=2), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
