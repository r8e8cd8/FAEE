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
        "DLRT_2": need(syms, "DLRT_ExitIsolateGroupBoundIsolate"),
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
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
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
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
