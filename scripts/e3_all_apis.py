# -*- coding: utf-8 -*-
"""
列出符号包 .symtab 中全部 Dart_* 函数符号 + 地址，按功能分类。
用于确定 E3-5 元数据枚举 / E4 主动调用哪些 API 可用。
输出：extract/e3_all_dart_apis.json + 控制台分类清单
"""
from __future__ import annotations
import sys, json, struct
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

ROOT = Path(__file__).resolve().parent.parent
REF = ROOT / "host" / "ref"
SYMS = REF / "libflutter_symbols.so"
OUT = ROOT / "extract" / "e3_all_dart_apis.json"

SHT_SYMTAB, SHT_DYNSYM = 2, 11
SHN_UNDEF = 0
STYPE = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC"}


def parse(data):
    end = "<" if data[5] == 1 else ">"
    e_shoff = struct.unpack_from(end + "Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 58)

    def sh(i):
        o = e_shoff + i * e_shentsize
        v = struct.unpack_from(end + "IIQQQQIIQQ", data, o)
        return dict(zip(("name_off", "type", "flags", "addr", "offset", "size",
                         "link", "info", "align", "entsize"), v), index=i)

    sections = [sh(i) for i in range(e_shnum)]
    apis = {}
    for s in sections:
        if s["type"] != SHT_SYMTAB or s["entsize"] < 24:
            continue
        strtab = sections[s["link"]]
        strs = data[strtab["offset"]:strtab["offset"] + strtab["size"]]
        for j in range(s["size"] // s["entsize"]):
            o = s["offset"] + j * s["entsize"]
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(end + "IBBHQQ", data, o)
            if st_shndx == SHN_UNDEF:
                continue
            nm = strs[st_name:strs.find(b"\x00", st_name)].decode("utf-8", "replace") if st_name < len(strs) else ""
            if nm.startswith("Dart_") and (st_info & 0xF) == 2:  # FUNC
                apis[nm] = {"value": hex(st_value), "size": st_size}
    return apis


# 关注的 API 分组
GROUPS = {
    "isolate_lifecycle": ["Dart_CreateIsolateGroup", "Dart_CreateIsolateInGroup", "Dart_CurrentIsolate",
                          "Dart_EnterIsolate", "Dart_ExitIsolate", "Dart_IsolateMakeRunnable",
                          "Dart_ShutdownIsolate", "Dart_EnterScope", "Dart_ExitScope",
                          "Dart_IsolateFlagsInitialize", "Dart_IsolateGroupData", "Dart_IsolateData"],
    "tag_deferred": ["Dart_SetLibraryTagHandler", "Dart_SetDeferredLoadHandler", "Dart_DeferredLoadComplete",
                     "Dart_DeferredLoadCompleteError", "Dart_SetMessageNotifyCallback"],
    "library_class_fn": ["Dart_LookupLibrary", "Dart_GetClassLibrary", "Dart_ClassGetClassLibrary",
                         "Dart_LibraryGetClassNames", "Dart_LibraryGetName", "Dart_GetLoadedLibraries",
                         "Dart_ClassGetFunctionNames", "Dart_GetFunctionNames", "Dart_GetFieldNames",
                         "Dart_ClassGetFieldNames", "Dart_LibraryGetDependencies", "Dart_LibraryGetName",
                         "Dart_GetLibrary", "Dart_ClassGetSuperClass", "Dart_ClassGetClassName"],
    "invoke": ["Dart_Invoke", "Dart_InvokeClosure", "Dart_InvokeField", "Dart_DartInvoke",
               "Dart_DartInvokeField", "Dart_DartInvokeClosure"],
    "handles_value": ["Dart_NewStringFromCString", "Dart_NewStringFromUTF8", "Dart_NewInteger",
                      "Dart_NewBoolean", "Dart_NewNull", "Dart_NewList", "Dart_NewMap",
                      "Dart_StringToCString", "Dart_IntegerToInt64", "Dart_BooleanValue",
                      "Dart_IsError", "Dart_GetError", "Dart_IsNull", "Dart_IsString", "Dart_IsInteger",
                      "Dart_ListLength", "Dart_ListGetAt", "Dart_GetType", "Dart_TypeToString"],
    "init": ["Dart_Initialize", "Dart_SetVMFlags", "Dart_Cleanup"],
}


def main():
    data = SYMS.read_bytes()
    apis = parse(data)
    result = {
        "experiment": "FAEE P0 / E3 all Dart_* APIs in .symtab",
        "engine_revision": "42d3d75a56efe1a2e9902f52dc8006099c45d937",
        "total_dart_funcs": len(apis),
        "groups": {},
        "all": apis,
    }
    for gname, names in GROUPS.items():
        result["groups"][gname] = {n: apis.get(n) for n in names}
        print("\n=== %s ===" % gname)
        for n in names:
            v = apis.get(n)
            print("  %-34s %s" % (n, (v["value"] + " size=" + str(v["size"])) if v else "MISSING (被消除)"))

    # 所有 Library/Class/Function 相关（模糊）
    print("\n=== 模糊匹配：Library/Class/Function/GetLoaded ===")
    fuzzy = sorted(n for n in apis if any(k in n for k in ("Library", "Class", "Function", "Loaded", "FieldNames")))
    for n in fuzzy:
        print("  %-40s %s" % (n, apis[n]["value"]))
    result["fuzzy_library_class_function"] = {n: apis[n] for n in fuzzy}

    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n总 Dart_* FUNC 符号数:", len(apis))
    print("报告:", OUT)


if __name__ == "__main__":
    main()
