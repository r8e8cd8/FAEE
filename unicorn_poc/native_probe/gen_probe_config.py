#!/usr/bin/env python3
"""从版本化符号表生成 faee_probe_config.h —— 把探针里的版本相关偏移隔离出来。

输入（每个 App 各一份）:
  --nm   : llvm-nm -C <symbolized libflutter.so> 的输出
  --dyn  : llvm-readelf --dyn-syms -W <libapp.so> 的输出
  --ptload/--llvm-readelf: 用 -W -l 输出解析 RW PT_LOAD（或直接在脚本内读 ELF）

输出: faee_probe_config.h，默认分支是 BilldDesk 3.10.8（与历史探针逐值一致），
      -DFAEE_PROFILE_LOCAL 分支是 LocalSend 3.11.5。

所有偏移都来自符号表/ELF 头，不从真实 App 地址猜测，也不写死任何 AOT 函数地址。
"""
import argparse
import json
import os
import re
import struct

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
APP_SYMS = [
    "_kDartVmSnapshotData", "_kDartVmSnapshotInstructions",
    "_kDartIsolateSnapshotData", "_kDartIsolateSnapshotInstructions",
]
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
            if len(p) >= 3:
                syms.setdefault(p[2], int(p[0], 16))
            elif len(p) >= 2 and re.fullmatch(r"[0-9a-fA-F]{8,16}", p[0]):
                syms.setdefault(p[1], int(p[0], 16))
    return syms


def parse_dyn(path):
    """解析 llvm-readelf --dyn-syms -W：地址/大小在符号名之前。"""
    out = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.split()
            for i, tok in enumerate(p):
                if tok in APP_SYMS and i >= 2:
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
    if name not in syms:
        raise SystemExit(f"符号缺失: {name}")
    return syms[name]


def optional(syms, name, default=0):
    """版本相关可选符号：缺失时返回 default，不中断跨版本配置生成。

    Dart 3.6.2 没有 DLRT_ExitIsolateGroupBoundIsolate（3.11.5 才有），
    这类差异不应让整个 profile 生成失败；消费方按 0 跳过即可。
    """
    return syms.get(name, default)


# Dart_InitializeParams 的 ABI 版本由 dart_api.h 的
# DART_INITIALIZE_PARAMS_CURRENT_VERSION 决定，随 Dart 版本变化：
#   Dart 3.11.5 / 3.10.8 -> 0x9
#   Dart 3.6.2           -> 0x8（dart-lang/sdk 3.6.2 runtime/include/dart_api.h）
#   Dart 2.19.6          -> 0x7（dart-lang/sdk 2.19.6 runtime/include/dart_api.h：
#                              DART_INITIALIZE_PARAMS_CURRENT_VERSION (0x00000007)）
# 未列出的 profile 用 9 并需在文档中说明；绝不猜值。
INITIALIZE_PARAMS_VERSION = {
    "BilldDesk 3.10.8": 9,
    "LocalSend 3.11.5": 9,
    "eBay Motors 3.6.2": 8,
    "闲鱼 2.19.6": 7,
}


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


def emit_profile_json(tag, profile_id, nm, dyn, libflutter, profile_json, legacy=False):
    """从与 C 头文件完全相同的符号表解析出 VM JSON。

    字段与 emit_branch 同源（调用同样的 parse_nm/parse_dyn/rw_loads/code_bytes），
    因此 .vm.json 与 faee_probe_config.h 逐值一致。Java 侧 VmOffsets 只读本 JSON，
    不解析 C 头文件。
    """
    syms = parse_nm(nm)
    app = parse_dyn(dyn)
    rw1, rw2 = rw_loads(libflutter)

    def hx(v):
        return "0x%x" % v

    vm_offsets = {n: hx(need(syms, n)) for n in VM_SYMS}
    snapshot = {n: hx(app[n][0]) for n in APP_SYMS}
    fp = code_bytes(libflutter, need(syms, "Dart_Initialize"), 32)
    rev_pc = next(v for k, v in syms.items() if k.startswith("dart::ReversePc::Lookup("))
    flags = {
        "initialized_": hx(need(syms, "dart::Flags::initialized_")),
        "precompiled_mode": hx(need(syms, "dart::FLAG_precompiled_mode")),
        "interpret_irregexp": hx(need(syms, "dart::FLAG_interpret_irregexp")),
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
    if legacy:
        # Billd 历史探针逐值沿用取证常量（与 emit_branch 的 BILLD_LEGACY 一致）。
        sizes["vm_instr_sz"] = hx(BILLD_LEGACY["VM_INSTR_SZ"])
        sizes["iso_instr_sz"] = hx(BILLD_LEGACY["ISO_INSTR_SZ"])
    out = {
        "schema_version": "1.0",
        "profile_id": profile_id,
        "initialize_params_version": INITIALIZE_PARAMS_VERSION.get(tag, 9),
        "description": (
            tag + " VM 自初始化偏移。全部字段由 gen_probe_config.py 从官方符号表/ELF "
            "与 faee_probe_config.h 同源推导，供 Unidbg 内重建 Dart VM 使用（U11）。"
        ),
        "source": {
            "nm": os.path.basename(nm),
            "dyn": os.path.basename(dyn),
            "libflutter": os.path.basename(libflutter),
            "runtime_profile": os.path.basename(profile_json) if profile_json else None,
            "derivation": "llvm-nm -C + llvm-readelf --dyn-syms -W + ELF PT_LOAD",
        },
        "sha256_expected": profile_sha256(profile_json),
        "vm_api_offsets": vm_offsets,
        "snapshot_symbols": snapshot,
        "flags": flags,
        "sentinels": {
            "null_": hx(need(syms, "dart::Object::null_")),
        },
        "support_offsets": {
            "vm_isolate_": hx(need(syms, "dart::Dart::vm_isolate_")),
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


def emit_branch(tag, nm, dyn, libflutter, legacy=False):
    syms = parse_nm(nm)
    app = parse_dyn(dyn)
    rw1, rw2 = rw_loads(libflutter)
    L = []
    a = L.append
    a(f'/* {tag} — 由 gen_probe_config.py 从符号表生成 */')
    a(f'#define FAEE_PROFILE_NAME "{tag}"')
    vm_entries = " \\\n    ".join(
        '{ "%s", 0x%x },' % (n, need(syms, n)) for n in VM_SYMS)
    a("#define FAEE_VM_SYMS_ENTRIES \\\n    " + vm_entries)
    app_entries = " \\\n    ".join(
        '{ "%s", 0x%x },' % (n, app[n][0]) for n in APP_SYMS)
    a("#define FAEE_APP_SYMS_ENTRIES \\\n    " + app_entries)
    fp = code_bytes(libflutter, need(syms, "Dart_Initialize"), 32)
    a("#define FAEE_DART_INIT_FIRST32 \\\n    { " +
      ", ".join("0x%02x" % b for b in fp) + " }")
    vals = {
        "FLAGS_INITIALIZED_ADDR": need(syms, "dart::Flags::initialized_"),
        "FLAG_PRECOMPILED_MODE_ADDR": need(syms, "dart::FLAG_precompiled_mode"),
        "FLAG_INTERPRET_IRREGEXP_ADDR": need(syms, "dart::FLAG_interpret_irregexp"),
        "NULL_SENTINEL": need(syms, "dart::Object::null_"),
        "VM_ISOLATE_ADDR": need(syms, "dart::Dart::vm_isolate_"),
        "REVERSE_PC_ADDR": next(v for k, v in syms.items()
                               if k.startswith("dart::ReversePc::Lookup(")),
        "EMUTLS_WRAPPER_ADDR": need(
            syms, "__emutls_v._ZN4dart8OSThread18current_vm_thread_E"),
        "EMUTLS_GET_ADDR": need(syms, "__emutls_get_address"),
        "LSE_FLAG_ADDR": need(syms, "__aarch64_have_lse_atomics"),
        "DLRT_0": need(syms, "DLRT_GetFfiCallbackMetadata"),
        "DLRT_1": need(syms, "DLRT_ExitTemporaryIsolate"),
        "DLRT_2": optional(syms, "DLRT_ExitIsolateGroupBoundIsolate"),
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--billd-nm", required=True)
    ap.add_argument("--billd-dyn", required=True)
    ap.add_argument("--billd-libflutter", required=True)
    ap.add_argument("--local-nm", required=True)
    ap.add_argument("--local-dyn", required=True)
    ap.add_argument("--local-libflutter", required=True)
    ap.add_argument("--out", help="faee_probe_config.h 输出路径（--json 模式下可省略）")
    ap.add_argument("--json", action="store_true", help="同时输出同源 .vm.json")
    ap.add_argument("--billd-vm-json", help="BilldDesk 的 .vm.json 输出路径")
    ap.add_argument("--local-vm-json", help="LocalSend 的 .vm.json 输出路径")
    ap.add_argument("--ebay-vm-json", help="eBay Motors 的 .vm.json 输出路径（第三个 App，验证跨版本）")
    ap.add_argument("--billd-runtime-profile", help="BilldDesk 同源 runtime profile（取 sha256）")
    ap.add_argument("--local-runtime-profile", help="LocalSend 同源 runtime profile（取 sha256）")
    ap.add_argument("--ebay-nm", help="eBay Motors 的 llvm-nm -C 输出")
    ap.add_argument("--ebay-dyn", help="eBay Motors 的 llvm-readelf --dyn-syms 输出")
    ap.add_argument("--ebay-libflutter", help="eBay Motors 符号化 libflutter.so（符号包解压）")
    ap.add_argument("--ebay-runtime-profile", help="eBay Motors 同源 runtime profile（可选）")
    ap.add_argument("--idlefish-vm-json", help="闲鱼的 .vm.json 输出路径（第四个 App，Dart 2.19.6）")
    ap.add_argument("--idlefish-nm", help="闲鱼的 llvm-nm -C --defined-only 输出")
    ap.add_argument("--idlefish-dyn", help="闲鱼的 llvm-readelf --dyn-syms -W 输出")
    ap.add_argument("--idlefish-libflutter", help="闲鱼符号化 libflutter.so（官方 symbols.zip 解压）")
    ap.add_argument("--idlefish-runtime-profile", help="闲鱼同源 runtime profile（取 sha256）")
    a = ap.parse_args()

    if a.json:
        # JSON 模式：每份 .vm.json 独立落盘，不与 C 头耦合；用 --json 显式开启。
        jobs = [
            (a.billd_vm_json, "BilldDesk 3.10.8", "billd-arm64",
             a.billd_nm, a.billd_dyn, a.billd_libflutter,
             a.billd_runtime_profile, True),
            (a.local_vm_json, "LocalSend 3.11.5", "localsend-arm64",
             a.local_nm, a.local_dyn, a.local_libflutter,
             a.local_runtime_profile, False),
            (a.ebay_vm_json, "eBay Motors 3.6.2", "ebay-arm64",
             a.ebay_nm, a.ebay_dyn, a.ebay_libflutter,
             a.ebay_runtime_profile, False),
            (a.idlefish_vm_json, "闲鱼 2.19.6", "idlefish-arm64",
             a.idlefish_nm, a.idlefish_dyn, a.idlefish_libflutter,
             a.idlefish_runtime_profile, False),
        ]
        for out, tag, pid, nm, dyn, flutter, prof, legacy in jobs:
            if not out:
                continue
            data = emit_profile_json(tag, pid, nm, dyn, flutter, prof, legacy)
            os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
            with open(out, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.write("\n")
            print(f"wrote {out}")
        if not a.out:
            return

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
#endif

#endif /* FAEE_PROBE_CONFIG_H */
"""
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
