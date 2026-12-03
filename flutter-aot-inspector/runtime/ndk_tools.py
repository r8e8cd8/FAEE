"""Android NDK 工具链自动探测（去硬编码）。

按以下优先级查找 clang / llvm-nm，找不到才报错，不猜测、不伪造路径：

  1. 显式参数 ``--clang`` / ``--nm`` / ``--ndk``
  2. 环境变量 ``ANDROID_NDK_HOME`` / ``ANDROID_NDK_ROOT``
  3. 环境变量 ``ANDROID_HOME`` / ``ANDROID_SDK_ROOT`` 下的 ``ndk/*``（取版本最高）
  4. PATH 中的 ``llvm-nm`` / ``aarch64-linux-android*-clang``

Windows 注意：NDK 的无扩展名 clang 是 shell 脚本，subprocess 无法直接执行，
必须选 ``.cmd`` 包装器；llvm-nm 选 ``.exe``。
"""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path
from typing import List, Optional

NDK_ROOT_ENVS = ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT")
SDK_ROOT_ENVS = ("ANDROID_HOME", "ANDROID_SDK_ROOT")


class ToolchainError(FileNotFoundError):
    """NDK 工具链缺失，附带可执行的修复建议。"""


def _version_key(path: Path):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", path.name)
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def find_ndk_root(explicit: Optional[str] = None) -> Optional[Path]:
    """定位 NDK 根目录，按上述优先级；未找到返回 None。"""
    candidates: List[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    for env in NDK_ROOT_ENVS:
        val = os.environ.get(env)
        if val:
            candidates.append(Path(val))
    for env in SDK_ROOT_ENVS:
        base = os.environ.get(env)
        if not base:
            continue
        ndk_dir = Path(base) / "ndk"
        if ndk_dir.is_dir():
            candidates.extend(sorted(
                (d for d in ndk_dir.iterdir() if d.is_dir()),
                key=_version_key,
                reverse=True,
            ))
    for c in candidates:
        if (c / "toolchains" / "llvm" / "prebuilt").is_dir():
            return c
    return None


def _tool_from_ndk(root: Path, names: List[str]) -> Optional[str]:
    prebuilt = root / "toolchains" / "llvm" / "prebuilt"
    if not prebuilt.is_dir():
        return None
    # 优先匹配当前主机平台的 prebuilt 目录
    hosts = sorted(
        (d for d in prebuilt.iterdir() if d.is_dir()),
        key=lambda d: (0 if d.name.startswith("windows-") else
                       1 if d.name.startswith("linux-") else
                       2 if d.name.startswith("darwin-") else 3, d.name),
    )
    for host in hosts:
        bindir = host / "bin"
        for name in names:
            p = bindir / name
            if p.is_file():
                return str(p)
    return None


def _order_for_windows(names: List[str]) -> List[str]:
    """Windows 下把 .cmd / .exe 放到无扩展名脚本之前。"""
    return sorted(names, key=lambda n: (0 if n.endswith((".cmd", ".exe")) else 1, n))


def find_clang(explicit: Optional[str] = None,
               ndk: Optional[str] = None) -> str:
    """定位 aarch64 Linux clang（优先 Android API 24）。"""
    if explicit:
        return explicit
    names = [
        "aarch64-linux-android24-clang.cmd",
        "aarch64-linux-android24-clang.exe",
        "aarch64-linux-android24-clang",
        "aarch64-linux-android-clang.cmd",
        "aarch64-linux-android-clang.exe",
        "aarch64-linux-android-clang",
    ]
    if os.name == "nt":
        names = _order_for_windows(names)
    root = find_ndk_root(ndk)
    if root:
        found = _tool_from_ndk(root, names)
        if found:
            return found
    for name in names:
        p = shutil.which(name)
        if p:
            return p
    raise ToolchainError(
        "未找到 aarch64 NDK clang。"
        "用 --clang 指定路径，或设置 ANDROID_NDK_HOME / ANDROID_HOME 指向已安装 NDK。"
    )


def find_nm(explicit: Optional[str] = None,
            ndk: Optional[str] = None) -> str:
    """定位 llvm-nm。"""
    if explicit:
        return explicit
    names = ["llvm-nm.exe", "llvm-nm"] if os.name == "nt" else ["llvm-nm", "llvm-nm.exe"]
    root = find_ndk_root(ndk)
    if root:
        found = _tool_from_ndk(root, names)
        if found:
            return found
    for name in names:
        p = shutil.which(name)
        if p:
            return p
    raise ToolchainError(
        "未找到 llvm-nm。"
        "用 --nm 指定路径，或设置 ANDROID_NDK_HOME / ANDROID_HOME 指向已安装 NDK。"
    )


def describe() -> str:
    """给诊断输出用的一行环境摘要。"""
    root = find_ndk_root()
    return f"NDK={root or '未探测到'}; ANDROID_HOME={os.environ.get('ANDROID_HOME', '-')}"
