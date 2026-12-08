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


# 额外 stage 注入点：基线 main() 中 MakeRunnable 之后的第一个注释锚点。
# 变体在锚点前插入 runtime/stages/*.c；基线文件本身不改动。
INJECT_ANCHOR = "    /* ---- 诊断阶段：内存取证 ---- */"
STAGES_DIR = Path(__file__).resolve().parent / "stages"

# stage 名 -> 片段文件。只登记随工程分发的扩展 stage。
EXTRA_STAGES = {
    "e21dump": "sandbox_dump.c",
}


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


# 必需偏移：缺失则无法生成可用的 host 变体（启动链/对象发现依赖）
# null_sentinel 不在必需里：Dart 3.12+ 把静态 dart::Object::null_ 改成
# dart::bin::CObject::null_ / Roots::null_obj() 运行时对象，旧 mangled 名解析不到；
# 而执行侧 Q1 消融（U11NoNullSentinelProfileTest）已证明 heapBase 走 8GiB reserve、
# 主链不需要 null_ 哨兵。把它列为必需会让 3.12+ 在 profile 生成阶段被误判为
# "结构性不支持"，实际只是可选能力降级，不能伪造地址补上。
REQUIRED_KEYS = (
    ["vm_" + n for n in VM_ORDER]
    + APP_ORDER
    + ["flags_initialized", "flag_precompiled_mode"]
)
# 可选偏移：缺失时能力降级，不影响 host 主体生成
# vm_isolate：Dart 3.13 移除静态 dart::Dart::vm_isolate_（改为 IsolateGroup 管理），
# 与 null_sentinel 同类降级；执行侧关卡 A 只调 Dart_Initialize，不依赖该字段。
OPTIONAL_KEYS = ["flag_interpret_irregexp", "null_sentinel", "vm_isolate"]


def _binary_hints(profile) -> List[str]:
    """从 profile 自身派生适用性校验关键词，取代硬编码的 3.10.8/BilldDesk。

    applies_to 形如：
      vm_*  -> 'libflutter.so@3.10.8@BilldDesk-v0.659.0-arm64'
      APP_* -> 'libapp.so@BilldDesk-v0.659.0-arm64'
    从中提取 dart 版本与 app 名，逐项与 offset 的 applies_to 交叉校验。
    """
    rt = profile.data.get("runtime", {})
    app = profile.data.get("app", {})
    dart = str(rt.get("dart_vm", ""))
    m = re.search(r"(\d+\.\d+\.\d+)", dart)
    hints: List[str] = []
    if m:
        hints.append(m.group(1))          # e.g. 3.10.8
    name = app.get("name", "")
    if name:
        hints.append(name)                # e.g. BilldDesk
    if not hints:
        raise VariantError(
            "profile 缺少 runtime.dart_vm / app.name，无法派生适用性校验关键词；"
            "拒绝生成（禁止用硬编码提示绕过适用边界）"
        )
    return hints


def build_offset_map(profile) -> Tuple[Dict, List[str]]:
    """从 profile 提取偏移。返回 (off, degraded)。

    - 必需偏移缺失 -> VariantError（结构化列出缺失项与影响）。
    - 可选偏移缺失 -> 记入 degraded，能力降级但不阻断。
    适用性校验关键词从 profile 自身派生，不硬编码 App/版本。
    """
    hints = _binary_hints(profile)
    off: Dict[str, int] = {}
    degraded: List[str] = []

    def match_hint(key: str) -> str:
        tag = profile.offset_applies_to(key)
        # 任一 hint 命中即认为适用（vm_* 用 dart 版本，APP_* 用 app 名）
        for h in hints:
            if h in tag:
                return h
        raise VariantError(
            f"offset {key} 标注适用于 '{tag}'，与 profile 自身 "
            f"(dart={hints[0] if hints else '?'}, app={hints[-1]}) 不符；"
            "禁止跨二进制复用"
        )

    missing_required = []
    for key in REQUIRED_KEYS:
        try:
            match_hint(key)
            off[key] = profile.offset(key)
        except Exception as e:
            if key in REQUIRED_KEYS and key not in profile.data["offsets"]:
                missing_required.append(key)
            else:
                raise
    if missing_required:
        raise VariantError(
            "profile 缺少必需偏移，无法生成 host 变体: "
            + ", ".join(missing_required)
            + "。缺失这些偏移会导致启动链/对象发现失败；"
            "请先用 symbol_resolver 从对应符号库解析并写入 profile。"
        )

    for key in OPTIONAL_KEYS:
        try:
            match_hint(key)
            off[key] = profile.offset(key)
        except Exception:
            # 可选偏移缺失：降级，保留基线值（generate 里不替换）
            degraded.append(key)
    return off, degraded


def generate(source: str, off: Dict, fingerprint_hex: str,
             baseline: Dict = BASELINE, degraded: List[str] | None = None
             ) -> Tuple[str, List[str]]:
    """生成变体源码。返回 (new_source, [修改项说明])。

    必需偏移严格 fail-closed；可选偏移（degraded）保留基线值不替换。
    """
    changes: List[str] = []
    degraded = set(degraded or [])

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
    # 可选偏移缺失时跳过替换（保留基线值），并在源码顶部标注能力降级。
    const_map = [
        ("FLAGS_INITIALIZED_ADDR", "flags_initialized", "flags_initialized"),
        ("FLAG_PRECOMPILED_MODE_ADDR", "flag_precompiled_mode", "flag_precompiled_mode"),
        ("FLAG_INTERPRET_IRREGEXP_ADDR", "flag_interpret_irregexp", "flag_interpret_irregexp"),
    ]
    const_map = [
        (cname, baseline[bkey], off[key])
        for cname, bkey, key in const_map
        if key not in degraded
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
    # 降级路径：Dart 3.12+ 无静态 null_ 符号（CObject::null_ 语义不同，禁止映射），
    # 保留源码里的基线常量不替换，并在 changes 里显式声明降级——绝不伪造地址。
    if "null_sentinel" in degraded or "null_sentinel" not in off:
        changes.append(
            "NULL_SENTINEL 未替换（能力降级）：3.12+ 无静态 null_ 符号，"
            "执行侧 heapBase 走 8GiB reserve，不依赖该哨兵；"
            "禁止用 CObject::null_ / api_null_ 冒充。"
        )
    else:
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

    # 7) 可选偏移降级：在源码顶部注入能力标注，防止误用基线值
    if degraded:
        banner = (
            "/* [FAEE-DERIVED] 能力降级声明（host_variant.py 自动生成）\n"
            " * 以下偏移在源 profile 中缺失，保留 3.11.5 基线值，对应能力不可用：\n"
        )
        for key in sorted(degraded):
            banner += f" *   - {key}: 缺失，对应能力不可用，禁止依赖\n"
        banner += " * 不要手工修改本文件；请更新 profile 后重新生成。\n */\n"
        src = banner + src
        for key in sorted(degraded):
            changes.append(f"[降级] {key}: 保留基线值 {_hex(baseline[key])}, 对应能力不可用")

    return src, changes


def inject_stages(source: str, stages=EXTRA_STAGES) -> Tuple[str, List[str]]:
    """把扩展 stage 片段注入变体源码（INJECT_ANCHOR 之前）。

    fail-closed：锚点必须恰好出现一次；片段必须含 `strcmp(stage, "<name>")`
    的分发；同一 stage 不得已存在于源码（防重复注入）。
    """
    if not stages:
        return source, []
    if source.count(INJECT_ANCHOR) != 1:
        raise VariantError(
            f"stage 注入锚点出现 {source.count(INJECT_ANCHOR)} 次（期望 1 次），"
            "基线源码结构可能已变，拒绝注入"
        )
    injected: List[str] = []
    chunks = []
    for name, fname in stages.items():
        path = STAGES_DIR / fname
        if not path.exists():
            raise VariantError(f"stage 片段不存在: {path}")
        snippet = path.read_text(encoding="utf-8")
        if f'strcmp(stage, "{name}")' not in snippet:
            raise VariantError(f"stage 片段 {fname} 未分发 stage '{name}'，拒绝注入")
        if f'strcmp(stage, "{name}")' in source:
            raise VariantError(f"stage '{name}' 已存在于源码，拒绝重复注入")
        if "\r\n" in source:
            snippet = snippet.replace("\r\n", "\n").replace("\n", "\r\n")
        chunks.append(snippet)
        injected.append(name)
    idx = source.index(INJECT_ANCHOR)
    return source[:idx] + "".join(chunks) + source[idx:], injected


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

    try:
        off, degraded = build_offset_map(profile)
        new_src, changes = generate(src_text, off, args.fingerprint_hex, degraded=degraded)
    except VariantError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        print("未生成变体（原 faee_host.c 未改动）。", file=sys.stderr)
        return 1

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
    if degraded:
        print(f"能力降级 {len(degraded)} 项:")
        for key in sorted(degraded):
            print(f"  - {key}: profile 缺失，保留基线值，对应能力不可用")
    return 0


if __name__ == "__main__":
    sys.exit(main())
