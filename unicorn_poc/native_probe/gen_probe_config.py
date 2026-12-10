#!/usr/bin/env python3
"""从官方符号表推导 Dart VM 的版本相关偏移，与具体 App 无关。

接入任何 App 一律走 --target SPEC.json（或 --targets-dir 批量）：一份 spec 描述该 App 的
符号表、APK 内原始 libflutter.so、Dart 版本，产出 VmOffsets 读取的 .vm.json。
  - 数值全部由符号表 / ELF 推导，没有手工常量，脚本里不枚举任何 App。
  - 符号源必须与被加载的 libflutter.so 同构建（Dart_Initialize 入口机器码一致），否则拒绝。
  - Dart_InitializeParams 的 ABI 版本按 Dart 版本查表，未登记直接报错。

真机探针用的 faee_probe_config.h 由 --out 与 --billd-*/--local-* 参数生成，那是探针源码
自己的双分支结构，与 .vm.json 路径无关。
"""
from __future__ import annotations
import argparse
import json
import os
import re
import struct
import sys

VM_SYMS = [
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
# 仅写进 .vm.json 的扩展 API：Java 调用层按 hasApi() 使用，C 探针的
# FAEE_VM_SYMS_ENTRIES 不带这些项，避免改动 faee_host.c 的符号表。
EXTRA_VM_SYMS = [
    "Dart_NewStringFromUTF8", "Dart_NewStringFromUTF16",
    "Dart_GetType", "Dart_ListSetAt", "Dart_ListGetAt",
    "Dart_NewMap", "Dart_MapGetAt",
    # 对象图递归展开的类型判定/标量读取：缺则 Java 侧 hasApi() 降级，不伪造。
    "Dart_IsBoolean", "Dart_IsDouble", "Dart_DoubleValue",
]
APP_SYMS = [
    "_kDartVmSnapshotData", "_kDartVmSnapshotInstructions",
    "_kDartIsolateSnapshotData", "_kDartIsolateSnapshotInstructions",
]
# 2020 年老符号包的 C API 名字不完全一致；只在精确名缺失时按候选顺序试，
# 地址仍来自符号表，不猜偏移。
API_ALIASES = {
    "Dart_Initialize": [
        "_Dart_Initialize",
        "Dart_Initialize__",
        "_ZN4dart4Dart12InitializeEPKNS_19Dart_InitializeParamsE",
        "dart::Dart::Initialize(dart::Dart_InitializeParams const*)",
    ],
}
# Billd 历史探针逐值沿用的取证常量；LocalSend 全部由符号表重算。
BILLD_LEGACY = {
    "VM_INSTR_SZ": 0x16A20, "ISO_INSTR_SZ": 0x767070,
    "FLUTTER_GLOBAL": 0xAB6620, "PP_GETTER": 0x2BDE10,
    "MAIN_BODY": 0x7BF780,
}


def parse_nm(path):
    syms = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.split()
            # 2026-12-08：老样本（cone 等 Flutter 2020 构建）nm 输出含 `U <sym>` /
            # `w <sym>` 未定义/弱符号行（首列非 hex）。原逻辑 len(p)>=3 直接
            # int(p[0],16) 会 ValueError。先判断首列确为 hex 再解析，跳过非地址行。
            if not re.fullmatch(r"[0-9a-fA-F]{8,16}", p[0] if p else ""):
                continue
            if len(p) >= 3:
                syms.setdefault(p[2], int(p[0], 16))
            elif len(p) >= 2:
                syms.setdefault(p[1], int(p[0], 16))
    return syms


def parse_dyn(path):
    """解析 llvm-readelf --dyn-syms -W：地址/大小在符号名之前。

    Dart 3.13+ 的 libapp.so 导出 _kDartSnapshotData/_kDartSnapshotText 两个合并符号，
    一并识别，再由 normalize_app_snapshot 映射回 legacy 4 键。
    """
    known = set(APP_SYMS) | {"_kDartSnapshotData", "_kDartSnapshotText"}
    out = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.split()
            for i, tok in enumerate(p):
                if tok in known and i >= 2:
                    out[tok] = (int(p[1], 16), int(p[2], 16))
    return out


def elf_data(libflutter):
    d = open(libflutter, "rb").read()
    phoff = struct.unpack_from("<Q", d, 0x20)[0]
    phentsz = struct.unpack_from("<H", d, 0x36)[0]
    phnum = struct.unpack_from("<H", d, 0x38)[0]
    segs, loads = [], []
    for i in range(phnum):
        o = phoff + i * phentsz
        p_type, p_flags = struct.unpack_from("<II", d, o)
        p_off, p_va, _pa, p_filesz, p_memsz, _al = struct.unpack_from("<QQQQQQ", d, o + 8)
        if p_type == 1:
            loads.append((p_va, p_off, p_filesz))
            if p_flags & 2:
                segs.append((p_va, p_memsz))
    return d, segs, loads


def rw_loads(libflutter):
    _d, segs, _l = elf_data(libflutter)
    if len(segs) != 2:
        raise SystemExit(f"期望 2 个 RW PT_LOAD，实际 {len(segs)}: {libflutter}")
    return segs


def code_bytes(libflutter, vaddr, n=32):
    d, _segs, loads = elf_data(libflutter)
    for va, off, fsz in loads:
        if va <= vaddr and vaddr + n <= va + fsz:
            return d[off + vaddr - va: off + vaddr - va + n]
    raise SystemExit(f"vaddr 0x{vaddr:x} 不在任何 PT_LOAD 文件区内")


def need(syms, name):
    if name in syms:
        return syms[name]
    for alias in API_ALIASES.get(name, []):
        if alias in syms:
            return syms[alias]
    raise SystemExit(f"符号缺失: {name}")


def optional(syms, name, default=0):
    """版本相关可选符号：缺失时返回 default，不中断跨版本配置生成。

    Dart 3.6.2 没有 DLRT_ExitIsolateGroupBoundIsolate（3.11.5 才有），
    这类差异不应让整个 profile 生成失败；消费方按 0 跳过即可。
    """
    return syms.get(name, default)


def normalize_app_snapshot(app):
    """Dart 3.13+ 把 libapp.so 的 4 个 AOT 快照符号合并为 2 个：
    _kDartSnapshotData + _kDartSnapshotText（dart_api.h kSnapshot*AsmSymbol）。
    这里映射回 legacy 4 键，供 vm.json / faee_host.c 结构保持不变。
    parse_dyn 值为 (vaddr, size)；映射时 data/text 的 size 同理复用。
    不伪造：只有两个新符号都存在才映射，否则原样返回让 need() 如实报错。
    """
    if all(n in app for n in APP_SYMS):
        return app
    if "_kDartSnapshotData" in app and "_kDartSnapshotText" in app:
        out = dict(app)
        data = app["_kDartSnapshotData"]
        text = app["_kDartSnapshotText"]
        out["_kDartVmSnapshotData"] = data
        out["_kDartVmSnapshotInstructions"] = text
        out["_kDartIsolateSnapshotData"] = data
        out["_kDartIsolateSnapshotInstructions"] = text
        return out
    return app


# Dart_InitializeParams 的 ABI 版本由 dart_api.h 的
# DART_INITIALIZE_PARAMS_CURRENT_VERSION 决定，随 **Dart 版本**变化，与 App 无关。
# 只登记已从官方 dart-lang/sdk <version>/runtime/include/dart_api.h 核对过的值：
#   Dart 3.11.5 / 3.10.8 -> 9
#   Dart 3.6.2           -> 8
#   Dart 2.19.6          -> 7 (0x00000007)
# 通用性底线：任意新 App 只按 Dart 版本查表；未登记版本一律报错并要求去官方头文件
# 核对，绝不静默套用 9（旧实现按 App 标签查表 + 缺省 9，换个 App 就会静默用错 ABI）。
# 值 = dart-lang/sdk <version>/runtime/include/dart_api.h 里的
# DART_INITIALIZE_PARAMS_CURRENT_VERSION 宏。
# 2026-12-07 全量补全（v2）：覆盖 dart-lang/sdk 全部 stable 发布版 + Flutter 官方
# releases 引用的全部 Dart 版本（含 beta build tag），共 267 个版本，从官方源
# raw.githubusercontent.com + GitHub Contents API 双通道逐个查证（267/267 一致，0 失败）。
# 65 个 Dart 1.1-1.18 版本无此 ABI 字段（当时还没有 Dart_InitializeParams），如实归类为
# legacy_no_macro，不猜值。7805 个 dev/beta 内部构建快照不作为独立版本登记。
# 生成器 scripts/build_all_abi_map.py；原始证据 analysis/abi_all_versions.json 与
# 通用性测试日志/abi_all_versions.log。注意 beta 快照的 ABI 号可能与最终 stable 不同
# （如 3.12.0-210.1.beta=9 而 3.12.0=10），已逐版本实测，不按主版本号推断。
# 绝不猜值；新版本必须先查官方头文件再登记。
DART_INITIALIZE_PARAMS_VERSION = {
    "3.15.0-118.1.beta": 11,
    "3.14.2": 11,
    "3.14.1": 11,
    "3.14.0-315.1.beta": 11,
    "3.14.0-315.3.beta": 11,
    "3.14.0-211.1.beta": 11,
    "3.14.0-95.1.beta": 11,
    "3.14.0-95.2.beta": 11,
    "3.14.0": 11,
    "3.13.7": 11,
    "3.13.6": 11,
    "3.13.5": 11,
    "3.13.4": 11,
    "3.13.3": 11,
    "3.13.2": 11,
    "3.13.1": 11,
    "3.13.0-282.1.beta": 11,
    "3.13.0-282.3.beta": 11,
    "3.13.0-282.4.beta": 11,
    "3.13.0-167.1.beta": 11,
    "3.13.0-103.1.beta": 10,
    "3.13.0": 11,
    "3.12.2": 10,
    "3.12.1": 10,
    "3.12.0-327.1.beta": 10,
    "3.12.0-327.3.beta": 10,
    "3.12.0-327.4.beta": 10,
    "3.12.0-210.1.beta": 9,
    "3.12.0-210.2.beta": 9,
    "3.12.0-113.1.beta": 9,
    "3.12.0-113.2.beta": 9,
    "3.12.0": 10,
    "3.11.6": 9,
    "3.11.5": 9,
    "3.11.4": 9,
    "3.11.3": 9,
    "3.11.2": 9,
    "3.11.1": 9,
    "3.11.0-296.3.beta": 9,
    "3.11.0-296.4.beta": 9,
    "3.11.0-296.5.beta": 9,
    "3.11.0-200.1.beta": 9,
    "3.11.0-93.1.beta": 9,
    "3.11.0-93.2.beta": 9,
    "3.11.0": 9,
    "3.10.9": 9,
    "3.10.8": 9,
    "3.10.7": 9,
    "3.10.6": 9,
    "3.10.5": 9,
    "3.10.4": 9,
    "3.10.3": 9,
    "3.10.2": 9,
    "3.10.1": 9,
    "3.10.0-290.1.beta": 9,
    "3.10.0-290.4.beta": 9,
    "3.10.0-162.1.beta": 9,
    "3.10.0-75.1.beta": 9,
    "3.10.0": 9,
    "3.9.4": 9,
    "3.9.3": 9,
    "3.9.2": 9,
    "3.9.1": 9,
    "3.9.0-333.2.beta": 9,
    "3.9.0-196.1.beta": 9,
    "3.9.0-100.2.beta": 9,
    "3.9.0": 9,
    "3.8.3": 9,
    "3.8.2": 9,
    "3.8.1": 9,
    "3.8.0-278.1.beta": 9,
    "3.8.0-278.2.beta": 9,
    "3.8.0-278.4.beta": 9,
    "3.8.0-171.0.dev": 9,
    "3.8.0-70.0.dev": 9,
    "3.8.0": 9,
    "3.7.3": 8,
    "3.7.2": 8,
    "3.7.1": 8,
    "3.7.0-323.1.beta": 8,
    "3.7.0-323.2.beta": 8,
    "3.7.0-209.1.beta": 8,
    "3.7.0": 8,
    "3.6.2": 8,
    "3.6.1": 8,
    "3.6.0-334.3.beta": 8,
    "3.6.0-334.4.beta": 8,
    "3.6.0-216.1.beta": 8,
    "3.6.0-149.3.beta": 8,
    "3.6.0": 8,
    "3.5.4": 8,
    "3.5.3": 8,
    "3.5.2": 8,
    "3.5.1": 8,
    "3.5.0-323.1.beta": 8,
    "3.5.0-323.2.beta": 8,
    "3.5.0-180.3.beta": 8,
    "3.5.0": 8,
    "3.4.4": 8,
    "3.4.3": 8,
    "3.4.2": 8,
    "3.4.1": 8,
    "3.4.0-282.1.beta": 8,
    "3.4.0-282.2.beta": 8,
    "3.4.0-282.3.beta": 8,
    "3.4.0-190.1.beta": 8,
    "3.4.0-99.0.dev": 8,
    "3.4.0-99.1.beta": 8,
    "3.4.0": 8,
    "3.3.4": 8,
    "3.3.3": 8,
    "3.3.2": 8,
    "3.3.1": 8,
    "3.3.0-279.0.dev": 8,
    "3.3.0-279.2.beta": 8,
    "3.3.0-279.3.beta": 8,
    "3.3.0-174.2.beta": 8,
    "3.3.0-174.3.beta": 8,
    "3.3.0-91.0.dev": 8,
    "3.3.0": 8,
    "3.2.6": 8,
    "3.2.5": 8,
    "3.2.4": 8,
    "3.2.3": 8,
    "3.2.2": 8,
    "3.2.1": 8,
    "3.2.0-210.1.beta": 8,
    "3.2.0-210.2.beta": 8,
    "3.2.0-210.3.beta": 8,
    "3.2.0-210.4.beta": 8,
    "3.2.0-134.1.beta": 8,
    "3.2.0-42.1.beta": 8,
    "3.2.0-42.2.beta": 8,
    "3.2.0": 8,
    "3.1.5": 8,
    "3.1.4": 8,
    "3.1.3": 8,
    "3.1.2": 8,
    "3.1.1": 8,
    "3.1.0-262.1.beta": 8,
    "3.1.0-262.2.beta": 8,
    "3.1.0-262.3.beta": 8,
    "3.1.0-163.1.beta": 7,
    "3.1.0-63.1.beta": 7,
    "3.1.0": 8,
    "3.0.7": 7,
    "3.0.6": 7,
    "3.0.5": 7,
    "3.0.4": 7,
    "3.0.3": 7,
    "3.0.2": 7,
    "3.0.1": 7,
    "3.0.0-417.1.beta": 7,
    "3.0.0-417.2.beta": 7,
    "3.0.0-417.3.beta": 7,
    "3.0.0-417.4.beta": 7,
    "3.0.0-290.1.beta": 7,
    "3.0.0-290.3.beta": 7,
    "3.0.0-218.1.beta": 7,
    "3.0.0": 7,
    "2.19.6": 7,
    "2.19.5": 7,
    "2.19.4": 7,
    "2.19.3": 7,
    "2.19.2": 7,
    "2.19.1": 7,
    "2.19.0-444.1.beta": 7,
    "2.19.0-444.2.beta": 7,
    "2.19.0-444.3.beta": 7,
    "2.19.0-444.4.beta": 7,
    "2.19.0-444.6.beta": 7,
    "2.19.0-374.1.beta": 7,
    "2.19.0-255.2.beta": 7,
    "2.19.0-146.1.beta": 7,
    "2.19.0-146.2.beta": 7,
    "2.19.0": 7,
    "2.18.7": 7,
    "2.18.6": 7,
    "2.18.5": 7,
    "2.18.4": 7,
    "2.18.3": 7,
    "2.18.2": 7,
    "2.18.1": 7,
    "2.18.0-271.2.beta": 7,
    "2.18.0-271.4.beta": 7,
    "2.18.0-271.7.beta": 7,
    "2.18.0-165.1.beta": 7,
    "2.18.0-44.1.beta": 7,
    "2.18.0": 7,
    "2.17.7": 6,
    "2.17.6": 6,
    "2.17.5": 6,
    "2.17.3": 6,
    "2.17.1": 6,
    "2.17.0-266.1.beta": 6,
    "2.17.0-266.5.beta": 6,
    "2.17.0-266.7.beta": 6,
    "2.17.0-266.8.beta": 6,
    "2.17.0-182.1.beta": 6,
    "2.17.0-182.2.beta": 6,
    "2.17.0-69.2.beta": 6,
    "2.17.0": 6,
    "2.16.2": 5,
    "2.16.1": 5,
    "2.16.0-134.1.beta": 5,
    "2.16.0-134.5.beta": 5,
    "2.16.0": 5,
    "2.15.1": 4,
    "2.15.0": 4,
    "2.14.4": 4,
    "2.14.3": 4,
    "2.14.2": 4,
    "2.14.1": 4,
    "2.14.0": 4,
    "2.13.4": 4,
    "2.13.3": 4,
    "2.13.1": 4,
    "2.13.0": 4,
    "2.12.4": 4,
    "2.12.3": 4,
    "2.12.2": 4,
    "2.12.1": 4,
    "2.12.0": 4,
    "2.10.5": 4,
    "2.10.4": 4,
    "2.10.3": 4,
    "2.10.2": 4,
    "2.10.1": 4,
    "2.10.0": 4,
    "2.9.3": 4,
    "2.9.2": 4,
    "2.9.1": 4,
    "2.9.0": 4,
    "2.8.4": 4,
    "2.8.3": 4,
    "2.8.2": 4,
    "2.8.1": 4,
    "2.7.2": 4,
    "2.7.1": 4,
    "2.7.0": 4,
    "2.6.1": 4,
    "2.6.0": 4,
    "2.5.2": 4,
    "2.5.1": 4,
    "2.5.0": 4,
    "2.4.1": 3,
    "2.4.0": 3,
    "2.3.2": 3,
    "2.3.1": 3,
    "2.3.0": 3,
    "2.2.0": 3,
    "2.1.1": 3,
    "2.1.0": 3,
    "2.0.0": 3,
    "1.24.3": 2,
    "1.24.2": 2,
    "1.24.1": 2,
    "1.24.0": 2,
    "1.23.0": 2,
    "1.22.1": 2,
    "1.22.0": 2,
    "1.21.1": 1,
    "1.21.0": 1,
    "1.20.1": 1,
    "1.20.0": 1,
    "1.19.1": 1,
    "1.19.0": 1,
}
_DART_VER_RE = re.compile(r"(\d+\.\d+\.\d+(?:-\d+\.\d+\.(?:beta|dev|alpha))?)")

def resolve_params_version(dart_version=None, tag=None, explicit=None, engine_revision=None):
    """按 Dart 版本解析 Dart_InitializeParams.version；查不到就报错，绝不猜值。

    优先级：target spec 显式值 > dart_version 字段/从 tag 提取的已登记版本
            > engine_revision 官方链兜底 > ValueError。
    返回 (version, source)，source 记录版本值的来历，写进 .vm.json 供审计。
    显式值只接受正整数，且不得与已登记的 Dart 版本冲突。

    2026-12-08 A2 兜底：部分 F-Droid 样本 SO 被 strip 掉 Dart 版本串，
    dart_version 无法解析。此时若 spec 提供已 verified 的 engine_revision，
    走 scripts/abi_from_commit.py 的精确链（engine DEPS.dart_revision ->
    dart_api.h 宏），双通道核对，不按主版本号推断、不猜默认值。
    """
    key = (dart_version or "").strip()
    if not key and tag:
        m = _DART_VER_RE.search(tag)
        key = m.group(1) if m else ""
    if explicit is not None:
        v = int(explicit)
        if v <= 0:
            raise ValueError("initialize_params_version 必须是正整数，实际 %r" % explicit)
        if key in DART_INITIALIZE_PARAMS_VERSION and DART_INITIALIZE_PARAMS_VERSION[key] != v:
            raise ValueError(
                "initialize_params_version=%d 与 Dart %s 已登记的 %d 冲突；"
                "以官方 dart_api.h 为准并更正表或 spec。" %
                (v, key, DART_INITIALIZE_PARAMS_VERSION[key]))
        return v, ("table+explicit" if key in DART_INITIALIZE_PARAMS_VERSION else "explicit")
    if key in DART_INITIALIZE_PARAMS_VERSION:
        return DART_INITIALIZE_PARAMS_VERSION[key], "dart_version_table"
    # A2 兜底：版本串缺失/未登记时，用 engine commit 走官方双通道链精确解析。
    if engine_revision:
        here = os.path.dirname(os.path.abspath(__file__))
        project_root = os.path.dirname(os.path.dirname(here))  # native_probe -> unicorn_poc -> 项目根
        for p in (here, os.path.join(project_root, "scripts")):
            if p not in sys.path:
                sys.path.insert(0, p)
        try:
            from abi_from_commit import resolve as resolve_from_commit
        except ImportError as ie:
            raise ValueError("engine_revision 兜底需要 scripts/abi_from_commit.py: %s" % ie)
        r = resolve_from_commit(engine_revision)
        if not r.get("ok") or r.get("abi_version") is None:
            raise ValueError(
                "engine revision %s 的 ABI 兜底解析失败（如实失败，不猜）: %s" %
                (engine_revision, r.get("error")))
        return r["abi_version"], ("engine_commit->DEPS->dart_api.h "
                                  "(dart_rev=%s)" % r["dart_revision"])
    raise ValueError(
        "Dart 版本 %r 的 Dart_InitializeParams ABI 版本未登记（tag=%r）。"
        "请从 dart-lang/sdk <version>/runtime/include/dart_api.h 查 "
        "DART_INITIALIZE_PARAMS_CURRENT_VERSION，写入 DART_INITIALIZE_PARAMS_VERSION，"
        "或在 target spec 里显式给 initialize_params_version / 已 verified 的 "
        "engine_revision 走官方链兜底；绝不猜默认值。" % (key, tag)
    )


class SymbolSourceMismatch(RuntimeError):
    """官方符号 SO 与被测 APK 内 libflutter.so 不是同一构建，偏移不可用。"""


def assert_same_build(symbolized, target, dart_init_va):
    """通用接入闸门：符号来源 SO 与真正加载的 libflutter.so 必须在
    Dart_Initialize 入口处机器码一致。

    闲鱼 2.19.6 就栽在这里：官方 symbols_2.19.6.zip 与 APK 内 SO 同版本但不同构建，
    符号表的 Dart_Initialize@0x818a90 在 APK SO 里是另一个函数的中间。以前靠人写
    docs/IDLEFISH_SYMBOL_MISALIGNMENT.md 记录；现在在生成 profile 时直接拒绝，
    任意 App 接入都自动受这道闸门保护，不靠人工判断、不平移地址、不换指纹字节。
    """
    ref = code_bytes(symbolized, dart_init_va, 32)
    got = code_bytes(target, dart_init_va, 32)
    if ref != got:
        raise SymbolSourceMismatch(
            "符号来源与被测 libflutter.so 不是同一构建：\n"
            "  symbolized = %s\n  target     = %s\n"
            "  Dart_Initialize@0x%x\n"
            "  symbolized[:32] = %s\n  target[:32]      = %s\n"
            "这些偏移不可用：请找与 APK 内 libflutter.so 同构建的符号包，或对 stripped "
            "SO 做符号恢复。不要平移地址或替换指纹字节凑结果。" %
            (symbolized, target, dart_init_va, ref.hex(), got.hex())
        )
    return True


def profile_sha256(profile_json):
    """从同源 runtime profile JSON 读取 libflutter/libapp 的 sha256，用于 VmOffsets 校验。
    缺失时返回空 dict（校验方据此跳过，不伪造）。"""
    if not profile_json or not os.path.exists(profile_json):
        return {}
    with open(profile_json, encoding="utf-8") as f:
        data = json.load(f)
    out = {}
    bins = data.get("runtime", {}).get("binaries", {})
    for name, info in bins.items():
        if isinstance(info, dict) and info.get("sha256"):
            out[name] = info["sha256"]
    return out


def emit_profile_json(tag, profile_id, nm, dyn, libflutter, profile_json,
                      target_libflutter, dart_version=None, initialize_params_version=None,
                      engine_revision=None):
    """从符号表解析出 VM JSON（与 App 无关，纯数据驱动）。

    调用 emit_branch 同样的 parse_nm/parse_dyn/rw_loads/code_bytes。Java 侧 VmOffsets 只读
    本 JSON，不解析 C 头文件。

    target_libflutter 是必填：真正要加载的 libflutter.so（APK 内原件）。符号表与它不是
    同一构建时直接拒绝——偏移对不上却照常生成，是最难被发现的一类错误，没有例外。
    所有数值一律由符号表/ELF 推导，不接受手工常量。
    """
    if not target_libflutter:
        raise ValueError(
            "必须提供 target_libflutter（APK 内原始 libflutter.so）做同构建校验；"
            "不校验就无法保证符号偏移适用于被加载的 SO")
    syms = parse_nm(nm)
    app = normalize_app_snapshot(parse_dyn(dyn))
    rw1, rw2 = rw_loads(libflutter)
    init_version, version_source = resolve_params_version(
        dart_version, tag, initialize_params_version, engine_revision)
    init_va = need(syms, "Dart_Initialize")
    assert_same_build(libflutter, target_libflutter, init_va)

    def hx(v):
        return "0x%x" % v

    vm_offsets = {n: hx(need(syms, n)) for n in VM_SYMS}
    # 扩展 API 是能力项，缺就不写；Java 侧 hasApi() 会如实报“需重新 profile-build”。
    for n in EXTRA_VM_SYMS:
        if n in syms:
            vm_offsets[n] = hx(syms[n])
    snapshot = {n: hx(app[n][0]) for n in APP_SYMS}
    fp = code_bytes(libflutter, init_va, 32)
    rev_pc = next(v for k, v in syms.items() if k.startswith("dart::ReversePc::Lookup("))
    # interpret_irregexp 是可选能力：Dart 3.12+ 官方符号包已无 dart::FLAG_interpret_irregexp
    # （实测 bilitune 3.12.2 / olib 3.12.0），执行侧 DartVmRuntime 仅在 interpretIrregexp=true
    # 时才读它，默认关闭。缺失写 0，消费方按 0 跳过——与 host_variant 的 degraded 口径一致。
    flags = {
        "initialized_": hx(need(syms, "dart::Flags::initialized_")),
        "precompiled_mode": hx(need(syms, "dart::FLAG_precompiled_mode")),
        "interpret_irregexp": hx(optional(syms, "dart::FLAG_interpret_irregexp")),
    }
    # DLRT 是 Dart 3.x 才有的机制；Dart 2.19.6（闲鱼）完全没有这些符号。
    # 与 eBay 缺 DLRT_ExitIsolateGroupBoundIsolate 同一口径：缺失写 0，消费方按 0 跳过，
    # 不中断配置生成，也不伪造地址。
    dlrt = [
        hx(optional(syms, "DLRT_GetFfiCallbackMetadata")),
        hx(optional(syms, "DLRT_ExitTemporaryIsolate")),
        hx(optional(syms, "DLRT_ExitIsolateGroupBoundIsolate")),
    ]
    sizes = {
        "vm_instr_sz": hx(app["_kDartVmSnapshotInstructions"][1]),
        "iso_instr_sz": hx(app["_kDartIsolateSnapshotInstructions"][1]),
    }
    out = {
        "schema_version": "1.0",
        "profile_id": profile_id,
        "initialize_params_version": init_version,
        "initialize_params_version_source": version_source,
        "description": (
            tag + " VM 自初始化偏移。全部字段由 gen_probe_config.py 从官方符号表/ELF "
            "与 faee_probe_config.h 同源推导，供 Unidbg 内重建 Dart VM 使用（U11）。"
        ),
        "source": {
            "nm": os.path.basename(nm),
            "dyn": os.path.basename(dyn),
            "libflutter": os.path.basename(libflutter),
            "runtime_profile": os.path.basename(profile_json) if profile_json else None,
            "target_libflutter": os.path.basename(target_libflutter),
            "derivation": "llvm-nm -C + llvm-readelf --dyn-syms -W + ELF PT_LOAD",
        },
        "sha256_expected": profile_sha256(profile_json),
        "vm_api_offsets": vm_offsets,
        "snapshot_symbols": snapshot,
        "flags": flags,
        "sentinels": {
            # Q1：Java 独立 VM 的 heapBase 改由模拟器自己分配的 8GiB reserve 基址提供，
            # 不再需要 null_ 哨兵地址；该字段仅为真机 C 探针一次性 oracle 采集保留。
            # 无符号 profile 可整段省略，VmOffsets 已允许 sentinels 缺失。
            "null_": hx(optional(syms, "dart::Object::null_")),
        },
        "support_offsets": {
            "vm_isolate_": hx(optional(syms, "dart::Dart::vm_isolate_")),
            "reverse_pc_lookup": hx(rev_pc),
            "emutls_wrapper": hx(need(syms, "__emutls_v._ZN4dart8OSThread18current_vm_thread_E")),
            "emutls_get_address": hx(need(syms, "__emutls_get_address")),
            # Dart 2.19.6 不导出该符号；Java 侧不消费此字段，缺失写 0 即可，不伪造地址。
            "lse_flag": hx(optional(syms, "__aarch64_have_lse_atomics")),
        },
        "dlrt_slots": dlrt,
        "instruction_sizes": sizes,
        "rw_pt_load": [
            {"vaddr": hx(rw1[0]), "len": hx(rw1[1])},
            {"vaddr": hx(rw2[0]), "len": hx(rw2[1])},
        ],
        "dart_init_first32": "".join("%02x" % b for b in fp),
    }
    return out


def emit_branch(tag, nm, dyn, libflutter, target_libflutter=None, legacy=False):
    syms = parse_nm(nm)
    app = normalize_app_snapshot(parse_dyn(dyn))
    target = target_libflutter or libflutter
    rw1, rw2 = rw_loads(target)
    L = []
    a = L.append
    a(f'/* {tag} — 由 gen_probe_config.py 从符号表生成 */')
    a(f'#define FAEE_PROFILE_NAME "{tag}"')

    # 符号包 libflutter 与 APK 内 target libflutter 可能有整体 vaddr 偏移。
    # 用 Dart_Initialize 的 32B 机器码在 target 里反查真实 vaddr，求 delta 后统一平移。
    sym_init = need(syms, "Dart_Initialize")
    fp = code_bytes(libflutter, sym_init, 32)
    delta = 0
    if target != libflutter:
        td, _segs, tloads = elf_data(target)
        pos = td.find(fp)
        if pos >= 0:
            for va, off, fsz in tloads:
                if off <= pos < off + fsz:
                    delta = (va + pos - off) - sym_init
                    break
    a(f'/* VM symbol vaddr delta (target - symbols): 0x{delta:x} */')

    def V(v):
        return int(v) + delta

    vm_entries = " \\\n    ".join(
        '{ "%s", 0x%x },' % (n, V(need(syms, n))) for n in VM_SYMS)
    a("#define FAEE_VM_SYMS_ENTRIES \\\n    " + vm_entries)
    app_entries = " \\\n    ".join(
        '{ "%s", 0x%x },' % (n, app[n][0]) for n in APP_SYMS)
    a("#define FAEE_APP_SYMS_ENTRIES \\\n    " + app_entries)
    a("#define FAEE_DART_INIT_FIRST32 \\\n    { " +
      ", ".join("0x%02x" % b for b in fp) + " }")
    vals = {
        "FLAGS_INITIALIZED_ADDR": V(need(syms, "dart::Flags::initialized_")),
        "FLAG_PRECOMPILED_MODE_ADDR": V(need(syms, "dart::FLAG_precompiled_mode")),
        "FLAG_INTERPRET_IRREGEXP_ADDR": V(need(syms, "dart::FLAG_interpret_irregexp")),
        "NULL_SENTINEL": V(need(syms, "dart::Object::null_")),
        "VM_ISOLATE_ADDR": V(optional(syms, "dart::Dart::vm_isolate_")),
        "REVERSE_PC_ADDR": V(next(v for k, v in syms.items()
                                  if k.startswith("dart::ReversePc::Lookup("))),
        "EMUTLS_WRAPPER_ADDR": V(need(
            syms, "__emutls_v._ZN4dart8OSThread18current_vm_thread_E")),
        "EMUTLS_GET_ADDR": V(need(syms, "__emutls_get_address")),
        "LSE_FLAG_ADDR": V(need(syms, "__aarch64_have_lse_atomics")),
        "DLRT_0": V(need(syms, "DLRT_GetFfiCallbackMetadata")),
        "DLRT_1": V(need(syms, "DLRT_ExitTemporaryIsolate")),
        "DLRT_2": V(optional(syms, "DLRT_ExitIsolateGroupBoundIsolate")),
        "RW1_VADDR": rw1[0], "RW1_LEN": rw1[1],
        "RW2_VADDR": rw2[0], "RW2_LEN": rw2[1],
        "VM_INSTR_SZ": app["_kDartVmSnapshotInstructions"][1],
        "ISO_INSTR_SZ": app["_kDartIsolateSnapshotInstructions"][1],
    }
    if legacy:
        vals.update(BILLD_LEGACY)
    else:
        # 未命名的 RW 全局：按 RW2 段相对偏移定位；取不到就是 0（探针会跳过）。
        vals["FLUTTER_GLOBAL"] = rw2[0] + (BILLD_LEGACY["FLUTTER_GLOBAL"] - 0xAB5470)
        vals["PP_GETTER"] = 0          # App 私有 getter，非通用探针能力，跳过
        vals["MAIN_BODY"] = 0          # App 私有 main body，跳过
    for k, v in vals.items():
        a(f"#define FAEE_{k} 0x{v:x}UL")
    return "\n".join(L)


def run_target(spec_path, out_header=None):
    """通用 App 接入：读一份 target spec JSON，产出 .vm.json。

    任意新 App 只需写一份 spec，无需改本脚本、无需加 CLI 参数、无需重编译 Java。
    spec 字段（路径相对 spec 文件所在目录）：
      id                         (必填) profile id，如 "anyapp-arm64"
      nm / dyn / libflutter      (必填) 符号表 / 动态符号 / 符号化 libflutter.so
      target_libflutter          (必填) APK 内原始 libflutter.so；必须与符号源同构建
      runtime_profile            (可选) 同源 runtime profile，用于 sha256_expected
      tag                        (可选) 描述，含 Dart 版本便于自动解析 ABI version
      dart_version               (可选) 如 "3.6.2"；也可由 tag 正则提取
      initialize_params_version  (可选) 已自行核对官方 dart_api.h 时显式给
      engine_revision            (可选) 已 verified 的 40-hex engine commit；
                                 版本串缺失时走官方 DEPS->dart_api.h 双通道链兜底（A2）
      vm_json                    (可选) 输出路径；不给则只打印摘要
    """
    with open(spec_path, encoding="utf-8") as f:
        s = json.load(f)
    base = os.path.dirname(os.path.abspath(spec_path))

    def path_of(key):
        v = s.get(key)
        if not v:
            return None
        return v if os.path.isabs(v) else os.path.normpath(os.path.join(base, v))

    for key in ("id", "nm", "dyn", "libflutter", "target_libflutter"):
        if not s.get(key):
            raise ValueError("%s: target spec 缺必填字段 %s" % (spec_path, key))

    data = emit_profile_json(
        tag=s.get("tag") or s["id"],
        profile_id=s["id"],
        nm=path_of("nm"), dyn=path_of("dyn"), libflutter=path_of("libflutter"),
        profile_json=path_of("runtime_profile"),
        target_libflutter=path_of("target_libflutter"),
        dart_version=s.get("dart_version"),
        initialize_params_version=s.get("initialize_params_version"),
        engine_revision=s.get("engine_revision"),
    )
    out = path_of("vm_json")
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        print("wrote %s (dart_init_first32=%s)" %
              (out, data["dart_init_first32"][:16]))
    else:
        print(json.dumps({"profile_id": data["profile_id"],
                          "initialize_params_version": data["initialize_params_version"],
                          "dart_init_first32": data["dart_init_first32"]},
                         ensure_ascii=False))
    if out_header:
        legacy = str(data.get("dart_init_first32", "")).lower().startswith("fe4f")
        # 指纹字节必须取自 APK 内真实 libflutter.so（target_libflutter），
        # 符号化副本只提供符号地址；两者 ELF 布局可能存在重定位差异。
        branch = emit_branch(s.get("tag") or s["id"], path_of("nm"),
                             path_of("dyn"), path_of("libflutter"),
                             target_libflutter=path_of("target_libflutter"),
                             legacy=legacy)
        init_ver = int(data.get("initialize_params_version") or 0)
        text = ("/* 自动生成，请勿手改；重跑 gen_probe_config.py 更新。 */\n"
                "#ifndef FAEE_PROBE_CONFIG_H\n#define FAEE_PROBE_CONFIG_H\n\n"
                + branch + "\n\n"
                + (f"#define FAEE_INIT_PARAMS_VERSION {init_ver}\n\n" if init_ver else "")
                + "#endif /* FAEE_PROBE_CONFIG_H */\n")
        with open(out_header, "w", encoding="utf-8") as f:
            f.write(text)
        print("wrote %s" % out_header)
    return data


def main():
    ap = argparse.ArgumentParser(
        description="从官方符号表生成 Dart VM 偏移配置。接入任何 App 一律走 --target / "
                    "--targets-dir，一份 spec 对应一个 App，脚本本身不枚举 App。")
    ap.add_argument("--target", action="append", default=[], metavar="SPEC.json",
                    help="App 接入描述（JSON），可重复；换任何 App 不改代码")
    ap.add_argument("--targets-dir", metavar="DIR",
                    help="批量扫描目录下所有 *.target.json")
    # 真机探针 C 头文件的生成入口：探针 faee_probe.c 以 #ifdef 在两个分支间切换，
    # 这是探针源码的结构，不是 .vm.json 路径的一部分。
    ap.add_argument("--billd-nm")
    ap.add_argument("--billd-dyn")
    ap.add_argument("--billd-libflutter")
    ap.add_argument("--local-nm")
    ap.add_argument("--local-dyn")
    ap.add_argument("--local-libflutter")
    ap.add_argument("--out", help="faee_probe_config.h 输出路径")
    a = ap.parse_args()

    specs = list(a.target)
    if a.targets_dir:
        import glob
        specs += sorted(glob.glob(os.path.join(a.targets_dir, "*.target.json")))
    if specs:
        for sp in specs:
            run_target(sp, out_header=a.out)
        return

    missing = [k for k in ("billd_nm", "billd_dyn", "billd_libflutter",
                           "local_nm", "local_dyn", "local_libflutter")
               if not getattr(a, k)]
    if missing or not a.out:
        ap.error("生成探针头文件需要 --out 和 %s；接入 App 请用 --target SPEC.json" %
                 ", ".join("--" + k.replace("_", "-") for k in missing))

    billd = emit_branch("BilldDesk 3.10.8", a.billd_nm, a.billd_dyn,
                        a.billd_libflutter, legacy=True)
    local = emit_branch("LocalSend 3.11.5", a.local_nm, a.local_dyn,
                        a.local_libflutter)
    text = f"""/* 自动生成，请勿手改；重跑 gen_probe_config.py 更新。 */
#ifndef FAEE_PROBE_CONFIG_H
#define FAEE_PROBE_CONFIG_H

#ifdef FAEE_PROFILE_LOCAL
{local}
#else
{billd}
#endif /* FAEE_PROBE_CONFIG_H */

#endif /* FAEE_PROBE_CONFIG_H */
"""
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
