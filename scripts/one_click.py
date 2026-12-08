#!/usr/bin/env python3
"""一键复现链：APK → profile → nm/dyn → vm.json →（可选）函数级 invoke。

把已验证的四步串成一条命令，每步实时打印进度，任何一步失败立即停止并如实报错，
不跳过、不伪造、不产出"部分成功"的绿灯产物。

步骤：
  1) profile_builder.build_profile  (APK 提取 SO + engine 探测 + 符号包下载 + 偏移解析)
  2) llvm-nm / llvm-readelf 生成 nm.txt / dyn.txt
  3) gen_probe_config --target spec 生成 .vm.json（版本串缺失时自动走 engine_revision 兜底）
  4) 可选：mvn -Dtest=U11GenericGateTest / U11GenericInvokeTest 跑关卡 A / 函数级

用法:
  python scripts/one_click.py <app.apk> --profile-id <id> --app-name <name> --app-version <ver>
      [--work-dir DIR] [--symbols-zip ZIP] [--invoke] [--gate-only]
      [--symbols-url URL] [--engine-revision REV]

产物写到 <work-dir>（默认 analysis/<profile-id>_autobuild/），vm.json 写到
flutter-aot-inspector/profiles/<profile-id>.vm.json。

纪律：失败的步不继续；每步的 stdout/stderr 实时透传；最终汇总列出每步 PASS/FAIL。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
NDK_TOOLS = Path(os.environ.get(
    "ANDROID_NDK_HOME", "D:/androidsdk/ndk/28.2.13676358"))


def log(msg: str):
    print(msg, flush=True)


def run(cmd: list[str], label: str, timeout: int = 900, cwd: Path | None = None,
        quiet: bool = False) -> bool:
    work_cwd = cwd or ROOT
    log(f"\n>>> [{label}] cwd={work_cwd.name}: {' '.join(str(c) for c in cmd)}")
    t = time.time()
    try:
        if quiet:
            # 工具原始输出（如 llvm-nm 上万行）写日志留证，不刷控制台；
            # 步骤开始/结束/耗时仍实时打印，满足"实时进度可见"。
            with open(ROOT / "analysis" / "one_click_tool_output.log", "a",
                      encoding="utf-8", errors="replace") as lf:
                lf.write(f"\n===== {label} =====\n")
                lf.flush()
                p = subprocess.run([str(c) for c in cmd], cwd=str(work_cwd),
                                   timeout=timeout, stdout=lf, stderr=subprocess.STDOUT)
        else:
            p = subprocess.run([str(c) for c in cmd], cwd=str(work_cwd), timeout=timeout)
        ok = p.returncode == 0
        log(f"<<< [{label}] {'PASS' if ok else 'FAIL'} "
            f"exit={p.returncode} {time.time()-t:.1f}s")
        return ok
    except subprocess.TimeoutExpired:
        log(f"<<< [{label}] FAIL 超时 {timeout}s")
        return False
    except Exception as e:
        log(f"<<< [{label}] FAIL 异常: {e}")
        return False


def find_tool(name: str) -> Path:
    p = NDK_TOOLS / "toolchains/llvm/prebuilt/windows-x86_64/bin" / name
    if p.exists():
        return p
    # PATH 兜底
    return Path(name)


def extract_dart_version(dart_vm: str | None) -> str | None:
    if not dart_vm:
        return None
    m = re.search(r"(\d+\.\d+\.\d+)", dart_vm)
    return m.group(1) if m else None


def main() -> int:
    ap = argparse.ArgumentParser(description="APK → profile → vm.json → invoke 一键链")
    ap.add_argument("apk", help="Flutter APK 路径")
    ap.add_argument("--profile-id", required=True)
    ap.add_argument("--app-name", required=True)
    ap.add_argument("--app-version", required=True)
    ap.add_argument("--package", default="")
    ap.add_argument("--work-dir", help="默认 analysis/<profile-id>_autobuild")
    ap.add_argument("--symbols-zip", help="本地官方符号包 zip（跳过下载）")
    ap.add_argument("--engine-revision", help="显式 engine commit（40-hex）")
    ap.add_argument("--symbols-url", help="显式符号包 URL")
    ap.add_argument("--invoke", action="store_true", help="跑函数级 invoke（额外 30-60s）")
    ap.add_argument("--gate-only", action="store_true", help="只跑关卡 A 不跑 invoke")
    ap.add_argument("--no-verify-bin", action="store_true",
                    help="跳过 Java 侧二进制指纹校验（仅诊断，不推荐）")
    args = ap.parse_args()

    apk = Path(args.apk).resolve()
    if not apk.exists():
        log(f"FAIL: APK 不存在: {apk}")
        return 1
    work = Path(args.work_dir).resolve() if args.work_dir else (
        ROOT / "analysis" / f"{args.profile_id}_autobuild")
    work.mkdir(parents=True, exist_ok=True)
    profile_path = ROOT / "flutter-aot-inspector" / "profiles" / f"{args.profile_id}.json"
    vm_path = ROOT / "flutter-aot-inspector" / "profiles" / f"{args.profile_id}.vm.json"
    profile_path.parent.mkdir(parents=True, exist_ok=True)

    results: dict[str, str] = {}

    # ---- 步骤 1：profile_builder ----
    pb_cmd = [sys.executable, "-m", "runtime.profile_builder", str(apk),
              "--profile-id", args.profile_id, "--app-name", args.app_name,
              "--app-version", args.app_version,
              "--work-dir", str(work), "--out", str(profile_path)]
    if args.package:
        pb_cmd += ["--package", args.package]
    if args.symbols_zip:
        pb_cmd += ["--symbols-zip", str(Path(args.symbols_zip).resolve())]
    if args.engine_revision:
        pb_cmd += ["--engine-revision", args.engine_revision]
    if args.symbols_url:
        pb_cmd += ["--symbols-url", args.symbols_url]
    ok = run(pb_cmd, "1/4 profile_builder", timeout=1200,
             cwd=ROOT / "flutter-aot-inspector")
    results["1 profile_builder"] = "PASS" if ok else "FAIL"
    if not ok or not profile_path.exists():
        log(f"终止：profile 未生成: {profile_path}")
        return 1

    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    rt = profile.get("runtime", {})
    engine_rev = rt.get("engine_revision") or args.engine_revision
    symbolized = rt.get("engine_symbol_source")
    dart_ver = extract_dart_version(rt.get("dart_vm"))
    log(f"[info] engine_rev={engine_rev} dart_version={dart_ver} symbolized={symbolized}")

    # 定位 APK 内原始 SO 与符号化 SO
    flutter_src = Path(symbolized) if symbolized and Path(symbolized).exists() else None
    if not flutter_src:
        cands = list(work.rglob("symbolized/libflutter.so"))
        flutter_src = cands[0] if cands else None
    binaries_dir = work / "binaries" / "lib" / "arm64-v8a"
    target_flutter = binaries_dir / "libflutter.so"
    target_app = binaries_dir / "libapp.so"
    if not flutter_src or not flutter_src.exists():
        log(f"FAIL: 找不到符号化 libflutter.so（work={work}）")
        results["2 nm/dyn"] = "FAIL"
        return 1
    if not target_flutter.exists() or not target_app.exists():
        log(f"FAIL: 找不到 APK 内 SO: {target_flutter} / {target_app}")
        results["2 nm/dyn"] = "FAIL"
        return 1

    # ---- 步骤 2：nm / dyn ----
    nm = find_tool("llvm-nm.exe")
    readelf = find_tool("llvm-readelf.exe")
    nm_txt = work / f"{args.profile_id}_nm.txt"
    dyn_txt = work / f"{args.profile_id}_dyn.txt"
    nm_proc = subprocess.run([str(nm), "-C", str(flutter_src)],
                             capture_output=True, timeout=600)
    ok_nm = nm_proc.returncode == 0
    if ok_nm:
        nm_txt.write_bytes(nm_proc.stdout)
    log(f"<<< [2/4 llvm-nm] {'PASS' if ok_nm else 'FAIL'} "
        f"exit={nm_proc.returncode} ({len(nm_proc.stdout)} bytes)")
    dyn_proc = subprocess.run([str(readelf), "--dyn-syms", "-W", str(target_app)],
                              capture_output=True, timeout=300)
    ok_dyn = dyn_proc.returncode == 0
    if ok_dyn:
        dyn_txt.write_bytes(dyn_proc.stdout)
    log(f"<<< [2/4 llvm-readelf] {'PASS' if ok_dyn else 'FAIL'} "
        f"exit={dyn_proc.returncode} ({len(dyn_proc.stdout)} bytes)")
    ok = ok_nm and ok_dyn and nm_txt.exists() and dyn_txt.exists()
    results["2 nm/dyn"] = "PASS" if ok else "FAIL"
    if not ok:
        log("终止：nm/dyn 生成失败")
        return 1

    # ---- 步骤 3：vm.json ----
    spec = {
        "id": f"{args.profile_id}-arm64",
        "tag": f"{args.app_name}-{args.app_version}-arm64",
        "nm": str(nm_txt),
        "dyn": str(dyn_txt),
        "libflutter": str(flutter_src),
        "target_libflutter": str(target_flutter),
        "runtime_profile": str(profile_path),
        "vm_json": str(vm_path),
    }
    if dart_ver:
        spec["dart_version"] = dart_ver
    # 版本串缺失时用 engine commit 兜底（A2）
    if not dart_ver and engine_rev:
        spec["engine_revision"] = engine_rev
        log(f"[info] Dart 版本串缺失，启用 engine_revision 兜底: {engine_rev}")
    spec_path = work / f"{args.profile_id}_spec.json"
    spec_path.write_text(json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8")
    ok = run([sys.executable, str(ROOT / "unicorn_poc/native_probe/gen_probe_config.py"),
              "--target", str(spec_path)], "3/4 gen_probe_config(vm.json)", timeout=300)
    results["3 vm.json"] = "PASS" if ok and vm_path.exists() else "FAIL"
    if not results["3 vm.json"].startswith("PASS"):
        log(f"终止：vm.json 生成失败: {vm_path}")
        return 1
    vm = json.loads(vm_path.read_text(encoding="utf-8"))
    log(f"[info] vm.json: ABI={vm.get('initialize_params_version')} "
        f"source={vm.get('initialize_params_version_source')}")

    # ---- 步骤 4：可选 invoke / gate ----
    test = "U11GenericGateTest" if args.gate_only else (
        "U11GenericInvokeTest" if args.invoke else None)
    if test:
        mvn_exe = "mvn.cmd" if os.name == "nt" else "mvn"
        mvn = [mvn_exe, "-q", "test", f"-Dtest={test}", "-DfailIfNoTests=false",
                f"-Dfaee.gate.name={args.profile_id}",
                f"-Dfaee.gate.vm={vm_path}",
                f"-Dfaee.gate.flutter={target_flutter}",
                f"-Dfaee.gate.app={target_app}"]
        ok = run(mvn, f"4/4 {test}", timeout=600, cwd=ROOT / "faee-unidbg")
        results[f"4 {test}"] = "PASS" if ok else "FAIL"
    else:
        results["4 invoke"] = "SKIP（未指定 --invoke / --gate-only）"

    log("\n=== 汇总 ===")
    for k, v in results.items():
        log(f"  {k}: {v}")
    return 0 if all(not str(v).startswith("FAIL") for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
