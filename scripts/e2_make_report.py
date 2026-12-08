# -*- coding: utf-8 -*-
"""合并 E2-0 三步结果，生成最终机器可读报告 extract/e2_symbol_audit.json。"""
from __future__ import annotations
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
E = ROOT / "extract"
s1 = json.loads((E / "e2_step1_symtab.json").read_text(encoding="utf-8"))
s2 = json.loads((E / "e2_step2_binary.json").read_text(encoding="utf-8"))
s3 = json.loads((E / "e2_step3_xref.json").read_text(encoding="utf-8"))
OUT = E / "e2_symbol_audit.json"

api_table = []
for name, rec in s1["apis"].items():
    x = s3["apis"].get(name, {})
    api_table.append({
        "api": name,
        "in_dynsym": rec["in_dynsym"],
        "in_symtab": rec["in_symtab"],
        "binding": rec["dynsym_entries"][0]["bind"] if rec["dynsym_entries"] else
                   (rec["symtab_entries"][0]["bind"] if rec["symtab_entries"] else None),
        "visibility": rec["dynsym_entries"][0]["vis"] if rec["dynsym_entries"] else
                      (rec["symtab_entries"][0]["vis"] if rec["symtab_entries"] else None),
        "symbol_type": rec["symtab_entries"][0]["type"] if rec["symtab_entries"] else None,
        "section": rec["symtab_entries"][0]["section"] if rec["symtab_entries"] else None,
        "value": rec["symtab_entries"][0]["value"] if rec["symtab_entries"] else None,
        "size": rec["symtab_entries"][0]["size"] if rec["symtab_entries"] else None,
        "dlsym_callable": rec["dlsym_callable"],
        "dynamic_relocations": rec.get("dynamic_relocations"),
        "in_exec_pt_load": x.get("apk_stripped", {}).get("in_exec_pt_load"),
        "file_offset_in_stripped": x.get("apk_stripped", {}).get("file_offset"),
        "full_body_sha256_identical": x.get("machine_code_identical"),
        "conclusion": x.get("conclusion") if x.get("found") else "符号不存在，无法静态定位",
    })

report = {
    "experiment": "FAEE P0 / E2-0 符号可用性核查（静态，不写宿主、不改 APK）",
    "date": "2026-12-01",
    "engine_revision": "42d3d75a56efe1a2e9902f52dc8006099c45d937",
    "flutter_version": "3.41.9 stable",
    "flutter_framework_commit": "00b0c91f06209d9e4a41f71b7a512d6eb3b9c694",
    "dart_version": "3.11.5 (stable)",
    "dart_sdk_tag_commit": "c70f78e7d682c158c15ca0c26c729b3ccb932284",
    "snapshot_hash": "78da37fed6bf1489361a312568249f3f",
    "materials": {
        "apk_stripped_libflutter": "extract/elf/libflutter.so",
        "symbols_zip": "host/ref/symbols_android-arm64-release.zip",
        "unstripped_libflutter": "host/ref/libflutter_symbols.so",
        "dart_api_h": "host/ref/dart_api_3.11.5.h",
        "dart_api_impl_cc": "host/ref/dart_api_impl_3.11.5.cc",
        "make_version_py": "host/ref/make_version_3.11.5.py",
        "engine_sources": ["host/ref/dart_vm.cc", "host/ref/dart_isolate.cc",
                            "host/ref/dart_snapshot.cc", "host/ref/android_shell_holder.cc"],
        "scripts": ["scripts/e2_symtab_check.py", "scripts/e2_binary_match.py",
                    "scripts/e2_xref_check.py", "scripts/e2_make_report.py"],
    },
    "step1_symtab": {
        "symtabs": s1["symtabs"],
        "Dart_names_in_dynsym": len(s1["all_Dart_names_in_dynsym"]),
        "Dart_names_in_symtab": len(s1["all_Dart_names_in_symtab"]),
        "dlsym_callable_apis": [k for k, v in s1["apis"].items() if v["dlsym_callable"]],
    },
    "step2_binary": {
        "apk_stripped": {k: s2["apk_stripped"][k] for k in
                         ("size", "sha256", "e_type", "e_machine", "build_id", "soname", "dynsym_count")},
        "symbols_unstripped": {k: s2["symbols_unstripped"][k] for k in
                               ("size", "sha256", "e_type", "e_machine", "build_id", "soname", "dynsym_count")},
        "comparison": s2["comparison"],
    },
    "step3_xref": s3["apis"],
    "Dart_SetVMFlags": s3["Dart_SetVMFlags"],
    "api_table": api_table,
    "conclusions": [
        {"level": "已证实", "text": "LocalSend CI 固定 FLUTTER_VERSION=\"3.41.9\"，构建命令 flutter build apk --split-per-abi（.github/workflows/build_android_apk.yml）。"},
        {"level": "已证实", "text": "Flutter 3.41.9 的 bin/internal/engine.version = 42d3d75a56efe1a2e9902f52dc8006099c45d937；该哈希同时是 libflutter.so 中 NUL 分隔的 40-hex 串。更正：它不是 framework commit。"},
        {"level": "已证实", "text": "官方制品库存在 flutter/42d3d75a…/android-arm64-release/symbols.zip（38,966,300 字节），内含未剥离 libflutter.so（146,802,064 字节）。"},
        {"level": "源码证实", "text": "Dart SDK tag 3.11.5 = commit c70f78e7…；按该版本 tools/make_version.py 对 15 个 VM 源文件计算 MD5 = 78da37fed6bf1489361a312568249f3f，与样本 Snapshot Hash 完全一致。"},
        {"level": "源码证实", "text": "dart_api.h @3.11.5：DART_INITIALIZE_PARAMS_CURRENT_VERSION = 0x00000009；Dart_Initialize / Dart_SetVMFlags 均返回 char*，NULL 表示成功。"},
        {"level": "ELF证实", "text": "10 个目标 API 中 9 个仅存在于符号版 .symtab，.dynsym 中 0 个；9 个均为 LOCAL / DEFAULT / FUNC，位于 .text。故 dlsym 无法解析。"},
        {"level": "ELF证实", "text": "两个 libflutter.so 的 Build ID 均为 0d216f3f630e1105257f8a3f74e22c…；e_type=3(ET_DYN)、e_machine=183(AARCH64)、PT_LOAD、.text/.rodata SHA256、.dynsym 名称列表全部一致；仅文件 SHA256 不同（剥离 .symtab/.debug）。判定为同一链接产物的剥离版与符号版。"},
        {"level": "ELF证实", "text": "9 个 API 的 st_value 均落在可执行 PT_LOAD 内；按 .text 换算的文件偏移处，剥离版与符号版整段函数体机器码 SHA256 完全一致。可据此静态定位，而非仅凭地址相同。"},
        {"level": "ELF证实", "text": "这些 API 无任何 .dynsym 动态重定位引用；名称不在 .dynstr 中（Dart_Initialize 字面串在 .rodata，Dart_SetVMFlags 仅在 .debug_str）。无动态链接可调用证据。"},
        {"level": "合理推断", "text": "Dart_SetVMFlags 在 dart_api_impl.cc:1188 有定义、dart_vm.cc:431 有调用，但符号版 .symtab 中无独立符号，名字仅残留于 .debug_str：推断被 LTO/ICF/--gc-sections 内联或消除。"},
        {"level": "合理推断", "text": "路线 A 的调用入口不是 dlsym，而是 dlopen APK 内 libflutter.so 后取加载基址 + 符号版 .symtab 的 st_value，按 dart_api.h @3.11.5 原型强转函数指针调用。"},
        {"level": "尚待实验", "text": "Dart_SetVMFlags 缺失是否影响 VM flags 设置（compressed-pointers 等）；若必需，需从 Dart_Initialize 内联调用点或其他入口解决。"},
        {"level": "尚待实验", "text": "Instructions 映射要求（对齐、RX 权限、ELF 加载地址直用 vs 独立映射）尚未做源码级核查。"},
        {"level": "尚待实验", "text": "Flutter Engine 的 Isolate 初始化流程（dart:ui / dart:io / Runtime Hooks / Class Provider）尚未精读；独立宿主能否完成 VM 初始化并加载 AOT Snapshot 需 E2 实验证明。"},
    ],
    "route_a_verdict": {
        "question": "路线 A 是否具备实际调用 Dart API 的条件？",
        "answer": "有条件具备：不是通过 dlsym，而是通过「Build ID 一致的官方符号包 .symtab 静态定位 + dlopen 基址 + st_value」直接调用。",
        "call_entry": "dlopen(APK 内 libflutter.so) → 取加载基址 base → 函数地址 = base + st_value（如 Dart_Initialize = base + 0xa1a72c）→ 按 dart_api.h @3.11.5 原型强转函数指针。",
        "prerequisites": [
            "宿主必须是 ARM64 Android（bionic）环境，普通 Linux 不能直接 dlopen 该 so",
            "为每个 Engine revision 维护 st_value 表（可由官方 symbols.zip 自动生成）",
            "Dart_InitializeParams.version 必须填 0x00000009，且 vm_snapshot_data/instructions 传入 libapp.so 的对应段",
            "Dart_SetVMFlags 无独立符号，VM flags 设置方式待实验",
            "compressed-pointers 等构建配置兼容性待实验",
        ],
        "blockers": [
            "无动态导出符号，dlsym / 常规动态链接路线不成立",
            "符号包只是静态定位材料，不是运行时导出接口",
            "VM 初始化成功与否、以及 Isolate 能否脱离 Flutter Engine 建立，尚未实验验证",
        ],
    },
    "route_decision": {
        "main": "路线 A：复用样本对应的 libflutter.so（Engine revision 已锁定、符号包已取得、静态定位已证实）",
        "backup": "路线 B：独立编译 Dart 3.11.5 VM（源码级 Snapshot Hash 已对齐，编译配置与加载兼容性尚待实验）",
    },
}
OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
print("saved:", OUT, "api_table rows:", len(api_table))
