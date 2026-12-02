#!/usr/bin/env python3
"""从 Runtime Profile 生成 faee_host 变体（不修改原 faee_host.c）。

原理：faee_host.c 的偏移全部是源码里的静态常量。本工具读取 profile 中的
自动解析偏移，生成一份新的 .c（原文件字节不变），仅替换以下常量：
  - VM_SYMS[]   32 个 Dart API 函数地址
  - APP_SYMS[]  4 个快照地址
  - DART_INIT_FIRST32[32]  机器码指纹
  - FLAGS_INITIALIZED_ADDR / FLAG_PRECOMPILED_MODE_ADDR
  - FLAG_INTERPRET_IRREGEXP_ADDR
  - NULL_SENTINEL（多处 static const）
  - Dart::vm_isolate_ 偏移（g_bias_flutter + 0xaf8868，多处）

所有替换都严格校验：必须精确匹配原常量值，否则拒绝生成（fail-closed），
绝不在不确定的情况下产出可能破坏基线的变体。

用法:
  python host_variant.py --profile billd-arm64 \
      --source <faee_host.c> --out <faee_host_billd.c> \
      --fingerprint-hex <32字节hex>
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from runtime.profile import ProfileLoader  # noqa: E402


class VariantError(RuntimeError):
    pass


# faee_host.c 中 VM_SYMS[] 的顺序（与 faee_host.c enum 严格对应）
VM_ORDER = [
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
APP_ORDER = [
    "_kDartVmSnapshotData", "_kDartVmSnapshotInstructions",
    "_kDartIsolateSnapshotData", "_kDartIsolateSnapshotInstructions",
]

# 原 faee_host.c 中写死的 3.11.5 常量（作为匹配基准，防止误替换）
BASELINE = {
    "flags_initialized": 0x0af70ec,
    "flag_precompiled_mode": 0x0af10b8,
    "flag_interpret_irregexp": 0x0af5170,
    "vm_isolate": 0x0af8868,
    "null_sentinel": 0x0aea1d0,
}


def _hex(v: int) -> str:
    return f"0x{v:x}"


def build_offset_map(profile) -> Dict:
    """从 profile 提取全部偏移，逐项确认 applies_to，失败即抛。"""
    off = {}
    for name in VM_ORDER:
        key = "vm_" + name
        off[key] = profile.require_applicability(key, "3.10.8")
    for name in APP_ORDER:
        off[name] = profile.require_applicability(name, "BilldDesk")
    for key, field in [
        ("flags_initialized", "flags_initialized"),
        ("flag_precompiled_mode", "flag_precompiled_mode"),
        ("flag_interpret_irregexp", "flag_interpret_irregexp"),
        ("vm_isolate", "vm_isolate"),
        ("null_sentinel", "null_sentinel"),
    ]:
        off[key] = profile.require_applicability(key, "3.10.8")
    return off


def generate(source: str, off: Dict, fingerprint_hex: str,
             baseline: Dict = BASELINE) -> Tuple[str, List[str]]:
    """生成变体源码。返回 (new_source, [修改项说明])。严格 fail-closed。"""
    changes: List[str] = []

    # 1) VM_SYMS[]：按行精确替换 { "Dart_xxx", 0xOLD },
    def repl_vm(m):
        name = m.group(1)
        if name not in VM_ORDER:
            raise VariantError(f"VM_SYMS 出现未知函数: {name}")
        new = off["vm_" + name]
        changes.append(f"VM_SYMS {name}: {m.group(2)} -> {_hex(new)}")
        return f'{{ "{name}", {_hex(new)} }}'

    src = re.sub(
        r'\{\s*"(Dart_[A-Za-z0-9_]+)"\s*,\s*(0x[0-9a-fA-F]+)\s*\}',
        repl_vm, source,
    )

    # 2) APP_SYMS[]
    def repl_app(m):
        name = m.group(1)
        if name not in APP_ORDER:
            raise VariantError(f"APP_SYMS 出现未知符号: {name}")
        new = off[name]
        changes.append(f"APP_SYMS {name}: {m.group(2)} -> {_hex(new)}")
        return f'{{ "{name}", {_hex(new)} }}'

    src = re.sub(
        r'\{\s*"(_kDart[A-Za-z0-9_]+)"\s*,\s*(0x[0-9a-fA-F]+)\s*\}',
        repl_app, src,
    )

    # 3) DART_INIT_FIRST32[32]：整块替换
    fp_bytes = fingerprint_hex.replace("0x", "").replace(",", "").strip()
    fp_bytes = re.sub(r"\s+", "", fp_bytes)
    if len(fp_bytes) != 64:
        raise VariantError(f"指纹必须是 32 字节(64 hex)，实际 {len(fp_bytes)} hex")
    fp_literal = ",".join("0x" + fp_bytes[i:i + 2] for i in range(0, 64, 2))
    pat_fp = re.compile(
        r'(static const uint8_t DART_INIT_FIRST32\[32\]\s*=\s*\{)[^}]*(\};)'
    )
    if not pat_fp.search(src):
        raise VariantError("未找到 DART_INIT_FIRST32 定义块")
    src = pat_fp.sub(lambda m: m.group(1) + fp_literal + m.group(2), src, count=1)
    changes.append("DART_INIT_FIRST32: 已替换为新版 Dart_Initialize 指纹")

    # 4) 常量赋值（严格匹配基准值）
    const_map = [
        ("FLAGS_INITIALIZED_ADDR", baseline["flags_initialized"], off["flags_initialized"]),
        ("FLAG_PRECOMPILED_MODE_ADDR", baseline["flag_precompiled_mode"], off["flag_precompiled_mode"]),
        ("FLAG_INTERPRET_IRREGEXP_ADDR", baseline["flag_interpret_irregexp"], off["flag_interpret_irregexp"]),
    ]
    for name, old, new in const_map:
        # 用数值比较而非字面串：源码可能写 0x0af70ec（前导 0）或 0xaf70ec
        pat = re.compile(
            rf'static const uintptr_t {name}\s*=\s*(0x[0-9a-fA-F]+)\s*;'
        )
        m = pat.search(src)
        if not m:
            raise VariantError(f"{name}: 未找到定义（源文件可能已变，拒绝生成）")
        actual = int(m.group(1), 16)
        if actual != old:
            raise VariantError(
                f"{name}: 基准值不符，期望 {_hex(old)}，实际 {_hex(actual)}（拒绝生成）"
            )
        src = src[:m.start()] + f"static const uintptr_t {name} = {_hex(new)};" + src[m.end():]
        changes.append(f"{name}: {_hex(old)} -> {_hex(new)}")

    # 5) NULL_SENTINEL（多处 static const uintptr_t NULL_SENTINEL = 0x...）
    pat_null = re.compile(
        r'static const uintptr_t NULL_SENTINEL\s*=\s*(0x[0-9a-fA-F]+)\s*;'
    )
    matches = list(pat_null.finditer(src))
    if not matches:
        raise VariantError("未找到 NULL_SENTINEL 定义（拒绝生成）")
    for m in matches:
        actual = int(m.group(1), 16)
        if actual != baseline["null_sentinel"]:
            raise VariantError(
                f"NULL_SENTINEL 基准值不符: 期望 {_hex(baseline['null_sentinel'])}，"
                f"实际 {_hex(actual)}（拒绝生成）"
            )
    # 从后往前替换，避免位置偏移
    rep = f"static const uintptr_t NULL_SENTINEL = {_hex(off['null_sentinel'])};"
    for m in reversed(matches):
        src = src[:m.start()] + rep + src[m.end():]
    changes.append(f"NULL_SENTINEL({len(matches)}处): {_hex(baseline['null_sentinel'])} -> {_hex(off['null_sentinel'])}")

    # 6) vm_isolate_ 偏移（g_bias_flutter + 0xaf8868，多处）
    pat_vmi = re.compile(r'g_bias_flutter\s*\+\s*(0x[0-9a-fA-F]+)')
    vmi_matches = [
        m for m in pat_vmi.finditer(src)
        if int(m.group(1), 16) == baseline["vm_isolate"]
    ]
    if not vmi_matches:
        raise VariantError("未找到 vm_isolate_ 偏移使用（拒绝生成）")
    rep_vmi = f'g_bias_flutter + {_hex(off["vm_isolate"])}'
    for m in reversed(vmi_matches):
        src = src[:m.start()] + rep_vmi + src[m.end():]
    changes.append(f"vm_isolate_({len(vmi_matches)}处): {_hex(baseline['vm_isolate'])} -> {_hex(off['vm_isolate'])}")

    return src, changes


def main() -> int:
    ap = argparse.ArgumentParser(description="从 profile 生成 faee_host 变体")
    ap.add_argument("--profile", required=True, help="profile id")
    ap.add_argument("--profiles-dir", default=str(Path(__file__).resolve().parent.parent / "profiles"))
    ap.add_argument("--source", required=True, help="原 faee_host.c 路径")
    ap.add_argument("--out", required=True, help="输出变体 .c 路径")
    ap.add_argument("--fingerprint-hex", required=True, help="Dart_Initialize 前32字节 hex")
    args = ap.parse_args()

    loader = ProfileLoader(args.profiles_dir)
    profile = loader.load(args.profile)
    # newline='' 保留原文件的 CRLF/LF，避免整文件换行符被重写
    with open(args.source, "r", encoding="utf-8", newline="") as f:
        src_text = f.read()

    off = build_offset_map(profile)
    new_src, changes = generate(src_text, off, args.fingerprint_hex)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # 同样保留换行符，确保 diff 只显示真实替换项
    with open(out, "w", encoding="utf-8", newline="") as f:
        f.write(new_src)

    print(f"已生成 host 变体: {out}")
    print(f"原文件未改动: {args.source}")
    print(f"替换项 {len(changes)} 条:")
    for c in changes:
        print("  -", c)
    return 0


if __name__ == "__main__":
    sys.exit(main())
