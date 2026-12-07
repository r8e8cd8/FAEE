#!/usr/bin/env python3
"""通用 Flutter AOT 引擎探测。

目标：从任意 App 的 stripped libflutter.so 中，自动识别
  1) Dart 版本字符串
  2) engine revision (40-hex commit)
然后据此推导官方符号包 URL，为「自动定位 Dart API 偏移」提供输入。

这是 E15 通用加载方案的第一步：不依赖任何写死偏移，从二进制自身取证。

用法:
  python engine_probe.py <libflutter.so>             # 默认即联网 verify（GCS HEAD 200）
  python engine_probe.py --dir <lib-dir>             # 自动找 libflutter.so
  python engine_probe.py <libflutter.so> --json
  python engine_probe.py <libflutter.so> --no-verify # 逃生口：离线启发式，标注 unverified

E16 P1 修复：早期版本用"取第一个 revision + 硬编码黑名单"选 engine commit，
在 Dart 3.0.6 上实证失效（误选 0d31aa1f...，正确应为 cdbeda788...）。
改为"符号包可达性验证"：逐个候选 revision 对官方 GCS 发 HEAD 请求，
返回 200 的才是真 engine commit（错误的返回 404）。这是对任意版本通用的判据，
不依赖任何预置 hash 名单。

2026-12-07 默认行为修正：verify 由默认 False 改为默认 True。原因——通用性测试中
多个样本（TiniesMerge 87f1315d / Aves Gallery 6062afaa / F-Droid 批次 d9f89f4d）
实证默认启发式选中 404 噪音 hash，只有 --verify 才拿到真 commit。一个已被证伪的
策略不应继续当默认。--verify 保留为 no-op（兼容既有脚本与文档），--no-verify
作为显式逃生口，离线场景可用但结果标注 unverified，不可作为 profile 依据。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional

# Dart 版本字符串：形如 "3.10.8 (stable) (Tue Jan 27 00:02:04 2026 -0800) on \"android_arm64\""
VER_RE = re.compile(
    rb"(\d+\.\d+\.\d+)\s*\((stable|beta|dev)\)\s*\(([^)]{5,80})\)\s*on\s*\"([^\"]+)\""
)
# engine revision：40 位小写 hex。libflutter.so 中会含多个 40-hex 串，
# 其中一部分是 Dart SDK 内部常量（跨版本固定），必须剔除。
# 这些是实测在两个不同 Dart 版本里都出现的"噪音"hash，不是 engine commit。
KNOWN_NON_ENGINE_HASHES = {
    "8888888888888888888888888888888888888888",
    "8c7a2ce01a77c96028fe2c8566f65c45ad9408d3",
    "97a699bf4812a18fb657c2779f5296a4ab2694d2",
}
ENGINE_RE = re.compile(rb"\b[0-9a-f]{40}\b")


def _is_engine_revision(candidate: str) -> bool:
    """剔除已知的 Dart SDK 内部常量 hash。"""
    if candidate in KNOWN_NON_ENGINE_HASHES:
        return False
    # 排除全同字符（如全 8、全 0、全 f）
    if len(set(candidate)) <= 2:
        return False
    return True

SYMBOLS_URL = (
    "https://storage.googleapis.com/flutter_infra_release/flutter/"
    "{engine_rev}/android-{abi}-release/symbols.zip"
)


def symbols_url_for(rev: str, abi: str) -> str:
    return SYMBOLS_URL.format(engine_rev=rev, abi=abi)


def verify_revision(rev: str, abi: str, timeout: float = 12.0) -> bool:
    """用官方 GCS HEAD 请求验证 revision 是否对应真实 symbols.zip。

    真 engine commit -> HTTP 200；噪音 hash / 其它 commit -> 404。
    这是对任意 Dart 版本通用的判据，取代硬编码黑名单（E16 P1）。
    """
    req = urllib.request.Request(symbols_url_for(rev, abi), method="HEAD",
                                 headers={"User-Agent": "faee-engine-probe/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status == 200
    except urllib.error.HTTPError:
        return False
    except Exception:
        # 某些环境 Python SSL 经代理握手失败，curl HEAD 可正常工作；以 curl 兜底。
        # 仍以官方 GCS 返回 200 为唯一判据，不放宽校验标准。
        try:
            # 代理链路上 GCS HEAD 偶发 SSL EOF，重试 3 次；仍只接受官方 200。
            for _ in range(3):
                proc = subprocess.run(
                    ["curl", "-s", "-o", os.devnull, "-w", "%{http_code}",
                     "-I", "--max-time", str(int(timeout)), symbols_url_for(rev, abi)],
                    capture_output=True, text=True, timeout=timeout + 5,
                )
                if proc.stdout.strip() == "200":
                    return True
            return False
        except Exception:
            return False  # 网络不可达时保守返回 False


def pick_engine_revision(revs: List[str], abi: str,
                         verify: bool) -> tuple[Optional[str], Dict[str, bool], str]:
    """从候选 revision 中选出真 engine commit。

    verify=True（默认）：逐个 HEAD 探测，返回第一个 200 的（唯一通用判据）。
    verify=False：仅 --no-verify 逃生口使用，降级为启发式"取第一个"，
                  标注 unverified——实测常命中噪音 hash，禁止作为 profile 依据。
    """
    checks: Dict[str, bool] = {}
    if verify:
        for r in revs:
            ok = verify_revision(r, abi)
            checks[r] = ok
            if ok:
                return r, checks, "verified"
        return None, checks, "failed"
    return (revs[0] if revs else None), checks, "unverified"


@dataclass
class EngineInfo:
    source: str
    size_bytes: int
    dart_version: Optional[str]
    dart_channel: Optional[str]
    dart_build_date: Optional[str]
    dart_target: Optional[str]
    engine_revisions: List[str]
    abi: str
    symbols_url: Optional[str]
    verified_engine_revision: Optional[str] = None
    revision_checks: Optional[Dict[str, bool]] = None
    verification: str = "unverified"  # verified / unverified / failed

    def to_dict(self) -> Dict:
        return asdict(self)


def detect_abi_from_path(path: Path) -> str:
    """从路径推断 ABI，如 /lib/arm64-v8a/libflutter.so -> arm64"""
    s = str(path).replace("\\", "/")
    if "arm64-v8a" in s or "aarch64" in s or "arm64" in s:
        return "arm64"
    if "armeabi-v7a" in s or "arm" in s:
        return "arm"
    if "x86_64" in s:
        return "x64"
    if "x86" in s:
        return "x86"
    return "arm64"  # 默认当前主流设备


def probe(path: Path, verify: bool = True) -> EngineInfo:
    if not path.exists():
        raise FileNotFoundError(path)
    data = path.read_bytes()

    ver = VER_RE.search(data)
    dart_version = ver.group(1).decode() if ver else None
    channel = ver.group(2).decode() if ver else None
    build_date = ver.group(3).decode("ascii", "ignore").strip() if ver else None
    target = ver.group(4).decode("ascii", "ignore") if ver else None

    revs = sorted({
        m.group().decode() for m in ENGINE_RE.finditer(data)
        if _is_engine_revision(m.group().decode())
    })

    abi = detect_abi_from_path(path)
    chosen, checks, verification = pick_engine_revision(revs, abi, verify)
    url = symbols_url_for(chosen, abi) if chosen else None

    return EngineInfo(
        source=str(path),
        size_bytes=len(data),
        dart_version=dart_version,
        dart_channel=channel,
        dart_build_date=build_date,
        dart_target=target,
        engine_revisions=revs,
        abi=abi,
        symbols_url=url,
        verified_engine_revision=chosen,
        revision_checks=checks,
        verification=verification,
    )


def find_libflutter(directory: Path) -> Path:
    candidates = list(directory.rglob("libflutter.so"))
    if not candidates:
        raise FileNotFoundError(f"在 {directory} 下未找到 libflutter.so")
    # 优先 arm64
    for p in candidates:
        if "arm64" in str(p):
            return p
    return candidates[0]


def main() -> int:
    ap = argparse.ArgumentParser(description="通用 Flutter AOT 引擎探测")
    ap.add_argument("so", nargs="?", help="libflutter.so 路径")
    ap.add_argument("--dir", help="包含 libflutter.so 的目录（自动查找）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    # 2026-12-07：verify 成为默认行为。--verify 保留为 no-op 以兼容既有脚本/文档；
    # --no-verify 是显式逃生口，仅用于离线取证，结果标注 unverified 不可作为 profile 依据。
    ap.add_argument("--verify", action="store_true",
                    help="兼容旧参数：默认已启用 verify，此开关为 no-op")
    ap.add_argument("--no-verify", action="store_true",
                    help="离线逃生口：跳过 GCS HEAD 验证，启发式取第一个候选（标注 unverified，不作为 profile 依据）")
    args = ap.parse_args()

    if args.dir:
        path = find_libflutter(Path(args.dir))
    elif args.so:
        path = Path(args.so)
    else:
        ap.error("需要 <libflutter.so> 或 --dir")

    do_verify = not args.no_verify
    info = probe(path, verify=do_verify)

    if args.json:
        print(json.dumps(info.to_dict(), ensure_ascii=False, indent=2))
        return 0

    print(f"文件: {info.source}")
    print(f"大小: {info.size_bytes} bytes")
    print(f"Dart 版本: {info.dart_version or '未识别'} ({info.dart_channel or '-'})")
    print(f"构建日期: {info.dart_build_date or '-'}")
    print(f"目标平台: {info.dart_target or '-'}")
    print(f"Engine revisions ({len(info.engine_revisions)}):")
    for r in info.engine_revisions:
        mark = ""
        if r in (info.revision_checks or {}):
            mark = " [OK]" if info.revision_checks[r] else " [404]"
        elif r == info.verified_engine_revision:
            mark = " [selected]"
        print(f"  - {r}{mark}")
    print(f"验证状态: {info.verification}")
    print(f"选定 engine revision: {info.verified_engine_revision or '无'}")
    print(f"符号包 URL: {info.symbols_url or '无法确定'}")
    if info.verification == "unverified":
        print("警告: --no-verify 逃生口结果未经 GCS HEAD 验证，实测常命中 404 噪音 hash，"
              "不可作为 profile 依据。", file=sys.stderr)
    elif info.verification == "failed":
        print("警告: 所有候选 revision 均未通过符号包验证，可能是网络不可达或版本过旧。",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
