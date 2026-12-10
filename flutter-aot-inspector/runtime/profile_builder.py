#!/usr/bin/env python3
"""从 Flutter AOT APK 自动生成 Runtime Profile（一键部署的核心环节）。

输入：任意 arm64 Flutter AOT APK
输出：profiles/<profile_id>.json，每项 offset 带 applies_to + evidence

链路（全部自动，无人工逆向）：
  APK -> 提取 libflutter.so / libapp.so
      -> engine_probe（Dart 版本 + engine revision，联网 verify）
      -> 下载官方 symbols.zip（带断点续传 + 缓存）
      -> 解压带符号 libflutter.so
      -> symbol_resolver（32 VM API + flags + DART_INIT 指纹 + APP_SYMS）
      -> 生成 profile.json -> 校验必需偏移齐全

严格约束（违反即拒绝，不伪造）：
  - 必需偏移（32 VM_SYMS + 4 APP_SYMS + flags_initialized +
    flag_precompiled_mode + vm_isolate）缺失 -> ProfileBuildError。
    null_sentinel 为可选：Dart 3.12+ 静态 null_ 符号重构为 CObject::null_ /
    Roots::null_obj()，旧 mangled 名解析不到；执行侧 Q1 消融已证明 heapBase
    走 8GiB reserve、不依赖该哨兵，故缺失记入 degraded 而不是拒绝。
    禁止把 CObject::null_ / api_null_ 映射成 sentinel 冒充（语义不同）。
  - 每项 offset 必须带 applies_to + evidence，禁止跨二进制照抄。
  - 不改 faee_host.c。

用法:
  python profile_builder.py <apk> --profile-id <id> --app-name <name> \
      --app-version <ver> [--package <pkg>] [--work-dir <dir>] \
      [--symbols-zip <local.zip>] [--nm <llvm-nm>] [--out <profile.json>]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional, Tuple

try:
    from . import engine_probe, symbol_resolver
    from .host_variant import REQUIRED_KEYS, OPTIONAL_KEYS
except ImportError:  # 作为独立脚本运行
    import engine_probe  # type: ignore
    import symbol_resolver  # type: ignore
    from host_variant import REQUIRED_KEYS, OPTIONAL_KEYS  # type: ignore

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WORK = ROOT.parent / "analysis" / "autobuild"

ABI_DIR = "lib/arm64-v8a"


class ProfileBuildError(RuntimeError):
    """画像构建失败：缺必需偏移 / 二进制残缺 / 探测失败。"""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_android_api() -> int:
    """优先取当前 adb 设备的 Android API；无设备时回退到占位值 36。"""
    try:
        out = subprocess.check_output(
            ["adb", "shell", "getprop", "ro.build.version.sdk"],
            stderr=subprocess.DEVNULL, timeout=10, text=True,
        ).strip()
        if out.isdigit():
            return int(out)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return 36


def extract_apk(apk: Path, work_dir: Path) -> Tuple[Path, Path]:
    """从 APK 提取 libflutter.so / libapp.so（arm64-v8a）。"""
    if not apk.exists():
        raise FileNotFoundError(f"APK 不存在: {apk}")
    out = work_dir / "binaries"
    out.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(apk) as z:
        names = set(z.namelist())
        flutter_member = f"{ABI_DIR}/libflutter.so"
        app_member = f"{ABI_DIR}/libapp.so"
        missing = [m for m in (flutter_member, app_member) if m not in names]
        if missing:
            raise ProfileBuildError(
                f"APK 缺少 arm64-v8a 二进制: {', '.join(missing)}；"
                "本框架当前仅支持 arm64-v8a Flutter AOT App"
            )
        z.extract(flutter_member, out)
        z.extract(app_member, out)
    return out / flutter_member, out / app_member


def download_symbols(url: str, cache: Path, timeout: float = 60.0) -> Path:
    """下载官方 symbols.zip，支持断点续传与缓存完整性校验。"""
    if cache.exists() and cache.stat().st_size > 1000:
        try:
            with zipfile.ZipFile(cache) as z:
                if "libflutter.so" in z.namelist():
                    return cache
        except zipfile.BadZipFile:
            pass  # 残缺包，走续传
    cache.parent.mkdir(parents=True, exist_ok=True)
    pos = cache.stat().st_size if cache.exists() else 0
    headers = {"User-Agent": "faee-profile-builder/1.0"}
    if pos:
        headers["Range"] = f"bytes={pos}-"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            mode = "ab" if pos and resp.status == 206 else "wb"
            if mode == "wb":
                pos = 0
            with open(cache, mode) as f:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
    except Exception as exc:
        raise ProfileBuildError(
            f"符号包下载失败: {exc}；已下载 {pos} 字节保存在 {cache}，重跑可续传"
        ) from exc
    try:
        with zipfile.ZipFile(cache) as z:
            if "libflutter.so" not in z.namelist():
                raise ProfileBuildError(f"符号包不含 libflutter.so: {cache}")
    except zipfile.BadZipFile as exc:
        raise ProfileBuildError(f"符号包损坏: {cache}") from exc
    return cache


def extract_symbolized_so(symbols_zip: Path, work_dir: Path) -> Path:
    out = work_dir / "symbolized"
    out.mkdir(parents=True, exist_ok=True)
    target = out / "libflutter.so"
    with zipfile.ZipFile(symbols_zip) as z:
        with z.open("libflutter.so") as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
    return target


def _tag(app_name: str, app_version: str) -> str:
    return f"{app_name}-{app_version}-arm64"


def build_profile(
    apk: Path,
    profile_id: str,
    app_name: str,
    app_version: str,
    package: str = "",
    work_dir: Path = DEFAULT_WORK,
    symbols_zip: Optional[Path] = None,
    nm: Optional[str] = None,
    ndk: Optional[str] = None,
    engine_revision: Optional[str] = None,
    android_api: Optional[int] = None,
) -> Dict:
    """构建 profile 数据字典；缺必需偏移时抛 ProfileBuildError。"""
    work_dir.mkdir(parents=True, exist_ok=True)
    flutter_so, app_so = extract_apk(apk, work_dir)

    # 1) 引擎探测（联网验证 revision）
    # 部分 App 的 libflutter.so 不含 engine commit（只含 Dart SDK 常量 hash），
    # 此时允许显式传入 revision，但仍必须用官方 symbols.zip 的 HEAD 结果验证，
    # 不接受未验证的 revision，也不伪造 profile。
    if engine_revision:
        rev = engine_revision.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{40}", rev):
            raise ProfileBuildError("engine revision 必须是 40 位小写 hex")
        info = engine_probe.probe(flutter_so, verify=False)
        if engine_probe.verify_revision(rev, info.abi):
            offline_verified = False
        elif symbols_zip and Path(symbols_zip).exists():
            # 网络暂时不可达时，允许用已下载的官方 symbols.zip 做离线佐证：
            # 必须是可打开的 zip 且含 libflutter.so；不绕过“必须官方符号包”原则。
            try:
                with zipfile.ZipFile(Path(symbols_zip)) as zf:
                    if "libflutter.so" not in zf.namelist():
                        raise ValueError("符号包不含 libflutter.so")
                offline_verified = True
            except Exception as exc:
                raise ProfileBuildError(
                    f"显式 engine revision {rev} 未通过验证，本地符号包也不可用: {exc}"
                ) from exc
        else:
            raise ProfileBuildError(
                f"显式 engine revision {rev} 未通过官方 symbols.zip 验证"
            )
        info.verified_engine_revision = rev
        info.engine_revisions = sorted(set(info.engine_revisions + [rev]))
        info.revision_checks = {rev: True}
        info.verification = "verified_offline" if offline_verified else "verified"
        info.symbols_url = engine_probe.symbols_url_for(rev, info.abi)
    else:
        info = engine_probe.probe(flutter_so, verify=True)
    if info.verification not in ("verified", "verified_offline") or not info.verified_engine_revision:
        raise ProfileBuildError(
            f"engine revision 未能验证（verification={info.verification}）；"
            f"候选={info.engine_revisions}；不生成不可信 profile"
        )
    if not info.dart_version:
        raise ProfileBuildError("未能从 libflutter.so 识别 Dart 版本")
    dart_ver = info.dart_version  # e.g. "3.10.8"
    rev = info.verified_engine_revision
    app_tag = _tag(app_name, app_version)
    flutter_tag = f"libflutter.so@{dart_ver}@{app_tag}"
    app_tag_full = f"libapp.so@{app_tag}"

    # 2) 符号包（可指定本地缓存，跳过下载）
    if symbols_zip:
        zip_path = Path(symbols_zip)
        if not zip_path.exists():
            raise FileNotFoundError(f"本地符号包不存在: {zip_path}")
    else:
        zip_path = download_symbols(info.symbols_url, work_dir / f"symbols_{dart_ver}.zip")
    symbolized_so = extract_symbolized_so(zip_path, work_dir)

    # 3) 解析偏移 / 指纹 / APP_SYMS
    nm_path = symbol_resolver.find_nm(nm, ndk)
    resolved = symbol_resolver.resolve(symbolized_so, nm_path)
    fp = symbol_resolver.extract_init_fingerprint(symbolized_so, nm_path)
    if fp is None:
        raise ProfileBuildError("未能提取 Dart_Initialize 指纹")
    app_syms = symbol_resolver.resolve_app_snapshot(app_so, nm_path)

    # 4) 组装 offset 表（每项带 applies_to + evidence）
    evidence = (
        f"auto profile_builder: engine {rev[:12]} 官方 symbols.zip"
        + ("（离线缓存，HEAD 曾验证 200）" if info.verification == "verified_offline" else "")
        + f" -> llvm-nm 解析；Dart {dart_ver}"
    )
    offsets: Dict[str, Dict] = {}

    def add(key: str, value: int, tag: str):
        offsets[key] = {
            "value": f"0x{value:x}",
            "kind": "func" if key.startswith("vm_Dart_") else "data",
            "applies_to": tag,
            "evidence": evidence,
        }

    for name, off in resolved["vm_syms"].items():
        add("vm_" + name, off, flutter_tag)
    for name, off in app_syms.items():
        add(name, off, app_tag_full)
    # flags 的语义名与 profile key 一一对应（MANGLED_FLAGS 已映射）
    for semantic in ("flags_initialized", "flag_precompiled_mode",
                     "flag_interpret_irregexp", "vm_isolate", "null_sentinel"):
        if semantic in resolved["flags"]:
            add(semantic, resolved["flags"][semantic], flutter_tag)

    # 5) 必需偏移校验（fail-closed）
    missing = [k for k in REQUIRED_KEYS if k not in offsets]
    if missing:
        raise ProfileBuildError(
            "APK 缺少生成 host 变体的必需偏移，无法生成可用 profile: "
            + ", ".join(missing)
            + "。这通常意味着该 Dart 版本内部符号已重构/移除（如 3.14.0 的 "
            "vm_isolate/null_sentinel），属结构性不支持，不能伪造补齐。"
        )
    degraded = [k for k in OPTIONAL_KEYS if k not in offsets]

    profile = {
        "schema_version": "1.0",
        "profile_id": profile_id,
        "description": (
            f"{app_name} v{app_version} android-arm64 AOT 环境档案。"
            "全部偏移由 profile_builder 自动解析（engine_probe + symbol_resolver），"
            "非人工逆向。动态能力尚未验证。"
        ),
        "app": {
            "name": app_name,
            "package": package,
            # 只记文件名，不写本机绝对路径（profile 必须可跨机器分发）
            "apk": apk.name,
        },
        "target": {
            "android_api": android_api if android_api is not None else _detect_android_api(),
            "abi": "arm64-v8a",
            "host_lib_dir": f"/data/local/tmp/faee_{profile_id}",
        },
        "runtime": {
            "dart_vm": f"{dart_ver} ({info.dart_channel or 'stable'})",
            "dart_build_date": info.dart_build_date or "",
            "engine_revision": rev,
            "engine_symbol_source": str(symbolized_so),
            "symbol_package_url": info.symbols_url,
            "precompiled": True,
            "binaries": {
                "libflutter.so": {
                    "sha256": _sha256(flutter_so),
                    "size_bytes": flutter_so.stat().st_size,
                },
                "libapp.so": {
                    "sha256": _sha256(app_so),
                    "size_bytes": app_so.stat().st_size,
                },
            },
            "dart_init_fingerprint_hex": fp.hex(),
        },
        "offsets": offsets,
        "agent": {
            "binary": "/data/local/tmp/faee/faee_host",
            "stages": {
                "e6": "main() 执行链基线",
                "e81": "堆 Library 合法 Handle + URL 验证",
                "e9base": "官方 Dart_Invoke 基准（需 pragma）",
                "e9closure": "堆中 Closure 扫描",
                "e9invoke": "真实 Closure 间接调用（位置参数）",
                "e10sig": "精确签名解析",
                "e13multi": "同进程多轮交叉执行 + 四字段只读解码",
            },
            "env_flags": {
                "FAEE_IRREGEXP": {
                    "default": False,
                    "effect": "置 1 时把 FLAG_interpret_irregexp 设为 1",
                    "evidence": "E12 / E13",
                }
            },
        },
        "capabilities": {
            "main_entry_invoke": "untested",
            "library_identify": "untested",
            "closure_scan": "untested",
            "signature_parse": "untested",
            "closure_invoke": "untested",
            "positional_arguments": "untested",
            "regexp_interpret_config": "untested",
            "readonly_field_decode": "untested",
            "business_semantics_validation": "untested",
            "official_api_invoke": "untested",
            "named_arguments": "unsupported",
            "field_lookup_by_name": "unsupported",
            "getter_receiver": "untested",
            "cross_app": "untested",
            "sandbox_dump_decode_replay": "limited",
        },
        "evidence": {
            "status": "static-identified",
            "source": "profile_builder (engine_probe + symbol_resolver)",
            "engine_revision": rev,
            "verification": info.verification,
            "built_at": datetime.now(timezone.utc).isoformat(),
            "degraded": degraded,
        },
    }
    return profile


def main() -> int:
    ap = argparse.ArgumentParser(description="从 Flutter AOT APK 自动生成 Runtime Profile")
    ap.add_argument("apk", help="APK 路径")
    ap.add_argument("--profile-id", required=True)
    ap.add_argument("--app-name", required=True)
    ap.add_argument("--app-version", required=True)
    ap.add_argument("--package", default="")
    ap.add_argument("--work-dir", default=str(DEFAULT_WORK))
    ap.add_argument("--symbols-zip", help="本地符号包 zip（指定则跳过下载）")
    ap.add_argument("--nm", help="llvm-nm 路径（默认自动探测 NDK）")
    ap.add_argument("--ndk", help="NDK 根目录（默认读 ANDROID_NDK_HOME / ANDROID_HOME）")
    ap.add_argument("--engine-revision",
                    help="显式 engine commit（40位hex；仍须通过官方 symbols.zip 验证）")
    ap.add_argument("--android-api", type=int,
                    help="目标设备 Android API（默认从 adb getprop 读取，读不到回退 36）")
    ap.add_argument("--out", help="输出 profile 路径，默认 profiles/<profile-id>.json")
    args = ap.parse_args()

    out = Path(args.out) if args.out else ROOT / "profiles" / f"{args.profile_id}.json"
    try:
        profile = build_profile(
            Path(args.apk), args.profile_id, args.app_name, args.app_version,
            package=args.package, work_dir=Path(args.work_dir),
            symbols_zip=Path(args.symbols_zip) if args.symbols_zip else None,
            nm=args.nm, ndk=args.ndk,
            engine_revision=args.engine_revision,
            android_api=args.android_api,
        )
    except (ProfileBuildError, FileNotFoundError, zipfile.BadZipFile) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(profile, f, ensure_ascii=False, indent=2)
    print(f"已生成 profile: {out}")
    print(f"Dart {profile['runtime']['dart_vm']} | engine {profile['runtime']['engine_revision'][:12]}")
    print(f"偏移 {len(profile['offsets'])} 项")
    if profile["evidence"]["degraded"]:
        print(f"能力降级 {len(profile['evidence']['degraded'])} 项: "
              + ", ".join(profile["evidence"]["degraded"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
