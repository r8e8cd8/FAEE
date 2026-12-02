#!/usr/bin/env python3
"""通用 Flutter AOT 引擎探测。

目标：从任意 App 的 stripped libflutter.so 中，自动识别
  1) Dart 版本字符串
  2) engine revision (40-hex commit)
然后据此推导官方符号包 URL，为「自动定位 Dart API 偏移」提供输入。

这是 E15 通用加载方案的第一步：不依赖任何写死偏移，从二进制自身取证。

用法:
  python engine_probe.py <libflutter.so>
  python engine_probe.py --dir <lib-dir>          # 自动找 libflutter.so
  python engine_probe.py <libflutter.so> --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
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


def probe(path: Path) -> EngineInfo:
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
    url = None
    if revs:
        # 优先第一个 revision（实测为当前 engine commit）
        url = SYMBOLS_URL.format(engine_rev=revs[0], abi=abi)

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
    args = ap.parse_args()

    if args.dir:
        path = find_libflutter(Path(args.dir))
    elif args.so:
        path = Path(args.so)
    else:
        ap.error("需要 <libflutter.so> 或 --dir")

    info = probe(path)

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
        print(f"  - {r}")
    print(f"符号包 URL: {info.symbols_url or '无法确定'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
