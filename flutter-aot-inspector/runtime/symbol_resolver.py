#!/usr/bin/env python3
"""通用 Dart API 偏移解析器。

输入：Flutter 官方符号包解出的带符号 libflutter.so（未 strip）
输出：faee_host.c 所需的全部偏移表（VM_SYMS / FLAGS / NULL_SENTINEL / vm_isolate_）

原理：符号库里 Dart_* 函数是 local 符号（t），flag 是 C++ mangled 全局（b）。
用 llvm-nm 解析后，与 stripped libflutter.so 的加载基址一致（同一 ELF，仅符号表被剥离），
因此偏移可直接用于 g_bias_flutter + offset。

这是 E15 通用加载方案的核心：任意 Dart 版本，只要能拿到官方符号包，就能自动定位，
无需人工逆向、无需改 faee_host.c 的 stage 逻辑。

用法:
  python symbol_resolver.py <symbolized_libflutter.so> [--nm <llvm-nm路径>] [--json]
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional

# faee_host.c VM_SYMS[] 中登记的全部 Dart API 函数名
VM_API_NAMES = [
    "Dart_Initialize", "Dart_CreateIsolateGroup", "Dart_CurrentIsolate",
    "Dart_EnterIsolate", "Dart_ExitIsolate", "Dart_ShutdownIsolate",
    "Dart_EnterScope", "Dart_ExitScope", "Dart_IsolateMakeRunnable",
    "Dart_Invoke", "Dart_LookupLibrary", "Dart_RootLibrary", "Dart_LibraryUrl",
    "Dart_GetClass", "Dart_NewStringFromCString", "Dart_NewInteger",
    "Dart_NewBoolean", "Dart_StringToCString", "Dart_IntegerToInt64",
    "Dart_BooleanValue", "Dart_IsError", "Dart_GetError", "Dart_IsNull",
    "Dart_IsString", "Dart_IsInteger", "Dart_IsLibrary", "Dart_GetField",
    "Dart_InvokeClosure", "Dart_NewList", "Dart_ToString", "Dart_IsList",
    "Dart_ListLength",
]

# C++ mangled 符号 -> faee_host.c 中的语义名
MANGLED_FLAGS = {
    "_ZN4dart21FLAG_precompiled_modeE": "flag_precompiled_mode",
    "_ZN4dart23FLAG_interpret_irregexpE": "flag_interpret_irregexp",
    "_ZN4dart4Dart11vm_isolate_E": "vm_isolate",
    "_ZN4dart5Flags12initialized_E": "flags_initialized",
    "_ZN4dart6Object5null_E": "null_sentinel",  # faee_host.c 的 NULL_SENTINEL
}

DEFAULT_NDK_NM = "D:/androidsdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-nm.exe"


def find_nm(explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    if Path(DEFAULT_NDK_NM).exists():
        return DEFAULT_NDK_NM
    for c in ("llvm-nm", "nm"):
        p = shutil.which(c)
        if p:
            return p
    raise FileNotFoundError("未找到 llvm-nm，请用 --nm 指定")


def parse_nm(nm: str, so: Path) -> Dict[str, int]:
    """解析 llvm-nm 输出为 {symbol: offset}"""
    out = subprocess.run(
        [nm, "--defined-only", str(so)],
        capture_output=True, text=True, timeout=180, check=True,
    ).stdout
    table: Dict[str, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        table[parts[-1]] = addr
    return table


# libapp.so 中导出的 AOT 快照符号（nm -D 可查，无需符号包）
APP_SNAPSHOT_SYMS = [
    "_kDartVmSnapshotData",
    "_kDartVmSnapshotInstructions",
    "_kDartIsolateSnapshotData",
    "_kDartIsolateSnapshotInstructions",
]


def resolve(symbolized_so: Path, nm: str) -> Dict:
    table = parse_nm(nm, symbolized_so)

    vm_syms: Dict[str, int] = {}
    missing = []
    for name in VM_API_NAMES:
        if name in table:
            vm_syms[name] = table[name]
        else:
            missing.append(name)

    flags: Dict[str, int] = {}
    for mangled, semantic in MANGLED_FLAGS.items():
        if mangled in table:
            flags[semantic] = table[mangled]

    return {
        "source": str(symbolized_so),
        "vm_syms": vm_syms,
        "flags": flags,
        "vm_syms_found": len(vm_syms),
        "vm_syms_total": len(VM_API_NAMES),
        "missing": missing,
    }


def extract_init_fingerprint(symbolized_so: Path, nm: str, n: int = 32) -> Optional[bytes]:
    """从带符号 libflutter.so 提取 Dart_Initialize 前 n 字节机器码。

    faee_host.c 用 DART_INIT_FIRST32[32] 做指纹校验，跨版本必须同步替换。
    第一个 PT_LOAD 段通常 vaddr==offset==0，故虚拟地址可直接当文件偏移；
    这里做通用段映射，避免假设。
    """
    table = parse_nm(nm, symbolized_so)
    if "Dart_Initialize" not in table:
        return None
    vaddr = table["Dart_Initialize"]
    data = symbolized_so.read_bytes()

    # 解析 ELF64 program headers，找包含 vaddr 的 PT_LOAD
    if data[:4] != b"\x7fELF" or data[4] != 2:
        return None
    import struct
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", data, o)[0]
        if p_type != 1:  # PT_LOAD
            continue
        p_offset = struct.unpack_from("<Q", data, o + 8)[0]
        p_vaddr = struct.unpack_from("<Q", data, o + 16)[0]
        p_filesz = struct.unpack_from("<Q", data, o + 32)[0]
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            off = p_offset + (vaddr - p_vaddr)
            return data[off:off + n]
    return None


def resolve_app_snapshot(app_so: Path, nm: str) -> Dict[str, int]:
    """从 AOT libapp.so 的动态符号表解析 4 个快照偏移。

    这些符号是导出的（R/T 类型），无需官方符号包，任意 App 都能直接取。
    """
    out = subprocess.run(
        [nm, "-D", "--defined-only", str(app_so)],
        capture_output=True, text=True, timeout=120, check=True,
    ).stdout
    table: Dict[str, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            try:
                table[parts[-1]] = int(parts[0], 16)
            except ValueError:
                pass
    return {name: table[name] for name in APP_SNAPSHOT_SYMS if name in table}


def main() -> int:
    ap = argparse.ArgumentParser(description="通用 Dart API 偏移解析")
    ap.add_argument("so", help="带符号的 libflutter.so")
    ap.add_argument("--nm", help="llvm-nm 路径")
    ap.add_argument("--app-so", help="可选：AOT libapp.so，一并解析快照偏移")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    so = Path(args.so)
    if not so.exists():
        print(f"文件不存在: {so}", file=sys.stderr)
        return 2
    nm = find_nm(args.nm)
    r = resolve(so, nm)

    if args.app_so:
        app_so = Path(args.app_so)
        if app_so.exists():
            r["app_snapshot_syms"] = resolve_app_snapshot(app_so, nm)

    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0

    print(f"符号库: {r['source']}")
    print(f"VM API: {r['vm_syms_found']}/{r['vm_syms_total']}")
    print("\n=== VM_SYMS ===")
    for name, off in r["vm_syms"].items():
        print(f"  {{ \"{name}\", 0x{off:x} }},")
    print("\n=== FLAGS ===")
    for name, off in r["flags"].items():
        print(f"  {name}: 0x{off:x}")
    if "app_snapshot_syms" in r:
        print("\n=== APP_SYMS (libapp.so) ===")
        for name, off in r["app_snapshot_syms"].items():
            print(f"  {{ \"{name}\", 0x{off:x} }},")
    if r["missing"]:
        print("\n未找到:", ", ".join(r["missing"]))
    return 0 if not r["missing"] else 1


if __name__ == "__main__":
    sys.exit(main())
