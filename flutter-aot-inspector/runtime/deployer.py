"""一键部署编排：APK -> profile -> host 变体 -> 编译 -> 推送 -> e3 冒烟。

只编排已有模块（profile_builder / host_variant / DeviceHost），不重写任何 VM 逻辑；
不改 faee_host.c。每步失败即停，返回结构化结果（含错误原因与证据）。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent

try:
    from . import ndk_tools
except ImportError:  # 作为独立脚本运行
    import ndk_tools  # type: ignore

DEFAULT_HOST_SOURCE = ROOT.parent / "host" / "faee_host" / "faee_host.c"
DEFAULT_DART_HEADER = ROOT.parent / "host" / "ref" / "dart_api_3.11.5.h"


class DeployError(RuntimeError):
    pass


def _run(cmd: List[str], timeout: int = 300,
         env: Optional[Dict] = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout,
                          env=env)


class Deployer:
    def __init__(self, work_dir: Path, adb: str = "adb", serial: Optional[str] = None,
                 clang: Optional[str] = None, ndk: Optional[str] = None,
                 nm: Optional[str] = None):
        self.work_dir = work_dir
        self.adb = adb
        self.serial = serial
        self.ndk = ndk
        self.nm = nm
        self.clang = clang or ndk_tools.find_clang(ndk=ndk)
        self.steps: List[Dict] = []

    def _record(self, step: str, ok: bool, detail: str = ""):
        self.steps.append({"step": step, "ok": ok, "detail": detail})

    def _adb(self, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
        cmd = [self.adb]
        if self.serial:
            cmd += ["-s", self.serial]
        # Git Bash/MSYS 会把 /data/local/tmp 误转成 Windows 路径，禁用路径转换
        env = os.environ.copy()
        env["MSYS_NO_PATHCONV"] = "1"
        env["MSYS2_ARG_CONV_EXCL"] = "*"
        return _run(cmd + list(args), timeout=timeout, env=env)

    def build_profile(self, apk: Path, profile_id: str, app_name: str,
                      app_version: str, package: str = "",
                      symbols_zip: Optional[Path] = None,
                      nm: Optional[str] = None,
                      ndk: Optional[str] = None,
                      out: Optional[Path] = None,
                      force: bool = False) -> Path:
        """步骤 1：从 APK 生成 profile。默认不覆盖已存在的 profile。"""
        from . import profile_builder
        out = out or (ROOT / "profiles" / f"{profile_id}.json")
        if out.exists() and not force:
            self._record("profile", False, f"{out} 已存在，拒绝覆盖（加 --force 显式覆盖）")
            raise DeployError(
                f"profile 已存在: {out}；为避免覆盖已验证档案，默认拒绝。"
                "确认要重建时显式传 --force。"
            )
        try:
            profile = profile_builder.build_profile(
                apk, profile_id, app_name, app_version, package=package,
                work_dir=self.work_dir, symbols_zip=symbols_zip,
                nm=nm or self.nm, ndk=ndk or self.ndk,
            )
        except Exception as exc:
            self._record("profile", False, str(exc))
            raise DeployError(f"画像构建失败: {exc}") from exc
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(profile, f, ensure_ascii=False, indent=2)
        self._record("profile", True, f"{out} ({len(profile['offsets'])} 项偏移)")
        return out

    def build_variant(self, profile_id: str, profile_path: Path,
                      extra_stages: bool = True) -> Path:
        """步骤 2：从 profile 生成 host 变体 C（原 faee_host.c 不变）。

        extra_stages=True 时把 runtime/stages/*.c 的扩展 stage（如 e21dump）注入变体；
        这些 stage 只用变体里已替换的符号，不含任何二进制专属常量。"""
        from . import host_variant
        from .profile import ProfileLoader
        prof = ProfileLoader(str(profile_path.parent)).load(profile_id)
        fp_hex = prof.data.get("runtime", {}).get("dart_init_fingerprint_hex")
        if not fp_hex:
            raise DeployError(
                f"profile '{profile_id}' 缺少 runtime.dart_init_fingerprint_hex"
                "（手写基线档案不含 Dart API 偏移/指纹），无法生成 host 变体；"
                "请用 `faee_cli.py profile-build --apk <app.apk> ...` 从 APK 生成完整 profile"
            )
        with open(DEFAULT_HOST_SOURCE, "r", encoding="utf-8", newline="") as f:
            src = f.read()
        try:
            off, degraded = host_variant.build_offset_map(prof)
            new_src, changes = host_variant.generate(src, off, fp_hex, degraded=degraded)
        except host_variant.VariantError as exc:
            self._record("variant", False, str(exc))
            raise DeployError(f"变体生成失败: {exc}") from exc
        stages: List[str] = []
        if extra_stages:
            try:
                new_src, stages = host_variant.inject_stages(new_src)
            except host_variant.VariantError as exc:
                self._record("variant", False, str(exc))
                raise DeployError(f"扩展 stage 注入失败: {exc}") from exc
        out = self.work_dir / f"faee_host_{profile_id}.c"
        with open(out, "w", encoding="utf-8", newline="") as f:
            f.write(new_src)
        self._record("variant", True,
                     f"{out} ({len(changes)} 项替换, 降级 {len(degraded)} 项, "
                     f"扩展 stage {len(stages)} 个)")
        return out

    def compile(self, variant_c: Path, binary_name: str = "faee_host") -> Path:
        """步骤 3：NDK clang 交叉编译为 aarch64 ELF。"""
        if not Path(self.clang).exists():
            self._record("compile", False, f"clang 不存在: {self.clang}")
            raise DeployError(f"NDK clang 不存在: {self.clang}，请用 --clang 指定")
        # faee_host.c 依赖同目录 dart_api header
        header_dst = variant_c.parent / "dart_api_3.11.5.h"
        if DEFAULT_DART_HEADER.exists():
            shutil.copy(DEFAULT_DART_HEADER, header_dst)
        out = self.work_dir / binary_name
        try:
            cp = _run([
                self.clang, "--target=aarch64-linux-android24", "-O2",
                "-fPIE", "-pie", "-o", str(out), str(variant_c),
            ], timeout=300)
        except OSError as exc:
            detail = f"无法执行 clang ({self.clang}): {exc}"
            self._record("compile", False, detail)
            raise DeployError(detail) from exc
        if cp.returncode != 0:
            detail = (cp.stderr or cp.stdout)[-2000:]
            self._record("compile", False, detail)
            raise DeployError(f"编译失败: {detail}")
        self._record("compile", True, f"{out} ({out.stat().st_size} bytes)")
        return out

    def _shell(self, command: str, timeout: int = 120):
        """shell 命令作为单个字符串下发（路径转换已在 _adb 禁用）。"""
        return self._adb("shell", command, timeout=timeout)

    def push(self, binary: Path, flutter_so: Path, app_so: Path,
             remote_dir: str) -> None:
        """步骤 4：推送 host 二进制 + 两个 so 到设备。"""
        self._shell(f"mkdir -p {remote_dir}")
        for local in (binary, flutter_so, app_so):
            r = self._adb("push", str(local), f"{remote_dir}/{local.name}", timeout=180)
            if r.returncode != 0:
                self._record("push", False, f"{local.name}: {r.stdout}{r.stderr}")
                raise DeployError(f"推送失败: {local.name}: {r.stdout}{r.stderr}")
        self._shell(f"chmod 755 {remote_dir}/{binary.name}")
        self._record("push", True, remote_dir)

    def run_stage(self, remote_dir: str, stage: str, *args: str,
                  timeout: int = 180) -> subprocess.CompletedProcess:
        """在设备上运行变体的任意 stage（参数原样拼接，调用方负责引号）。"""
        cmd = " ".join([f"{remote_dir}/faee_host", remote_dir, stage] + list(args))
        return self._shell(cmd, timeout=timeout)

    def smoke(self, remote_dir: str, stage: str = "e3") -> Dict:
        """步骤 5：真机 e3 冒烟，判定启动链是否成立。"""
        result = self._adb("shell", f"{remote_dir}/faee_host {remote_dir} {stage}",
                           timeout=180)
        out = result.stdout or ""
        signals = {
            "fingerprint_ok": "Dart_Initialize 指纹校验通过" in out,
            "init_ok": "Dart_Initialize 返回 NULL" in out,
            "isolate_ok": "isolate=" in out,
            "runnable_ok": "runnable 后 EnterIsolate OK" in out,
            "fail": "[FAEE-FAIL]" in out or "[FAEE-FAIL" in out,
        }
        passed = all([signals["fingerprint_ok"], signals["init_ok"],
                      signals["isolate_ok"], signals["runnable_ok"]]) \
            and not signals["fail"]
        self._record("smoke", passed, f"stage={stage}")
        return {
            "passed": passed,
            "stage": stage,
            "signals": signals,
            "output_tail": out[-3000:],
        }

    def result(self) -> Dict:
        return {"steps": self.steps, "ok": all(s["ok"] for s in self.steps)}
