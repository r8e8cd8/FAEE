# -*- coding: utf-8 -*-
"""
FAEE P0 / E3 —— 从官方符号包提取 E3 所需额外 Dart API 的 st_value + 机器码指纹。

E3 相比 E2 新增调用：
  Dart_IsolateFlagsInitialize / Dart_CreateIsolateGroup(已在 E2 表) /
  Dart_CurrentIsolate / Dart_EnterScope / Dart_ExitScope /
  Dart_IsolateMakeRunnable / Dart_SetLibraryTagHandler /
  Dart_SetDeferredLoadHandler / Dart_EnterIsolate / Dart_ExitIsolate(已在 E2 表) /
  Dart_ShutdownIsolate(已在 E2 表) / Dart_GetError / Dart_ExitScope /
  Dart_LookupLibrary / Dart_NewStringFromCString(已在 E2 表) / Dart_GetError

输出：extract/e3_symbol_audit.json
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
OUT = ROOT / "extract" / "e3_symbol_audit.json"
ENGINE = "42d3d75a56efe1a2e9902f52dc8006099c45d937"

# E3 需要的完整 API 集合（含 E2 已有的，便于统一生成地址表）
APIS = [
    # E2 已有
    "Dart_Initialize", "Dart_CreateIsolateGroup", "Dart_EnterIsolate",
    "Dart_ExitIsolate", "Dart_ShutdownIsolate", "Dart_Invoke",
    "Dart_NewStringFromCString", "Dart_NewInteger", "Dart_NewBoolean",
    # E3 新增
    "Dart_IsolateFlagsInitialize",
    "Dart_CurrentIsolate",
    "Dart_EnterScope",
    "Dart_ExitScope",
    "Dart_IsolateMakeRunnable",
    "Dart_SetLibraryTagHandler",
    "Dart_SetDeferredLoadHandler",
    "Dart_GetError",
    "Dart_IsError",
    "Dart_LookupLibrary",
    "Dart_ClassGetClassLibrary",
    "Dart_LibraryGetClassNames",
    "Dart_GetClassLibrary",
]

SHT_SYMTAB, SHT_DYNSYM = 2, 11
SHN_UNDEF = 0
BIND = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE"}
VIS = {0: "DEFAULT", 1: "INTERNAL", 2: "HIDDEN", 3: "PROTECTED"}
STYPE = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE", 10: "GNU_IFUNC"}


def parse_elf(data: bytes):
    end = "<" if data[5] == 1 else ">"
    e_type, e_machine = struct.unpack_from(end + "HH", data, 16)
    e_phoff, e_shoff = struct.unpack_from(end + "QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHHHH", data, 54)

    def sh(i):
        o = e_shoff + i * e_shentsize
        v = struct.unpack_from(end + "IIQQQQIIQQ", data, o)
        return dict(zip(("name_off", "type", "flags", "addr", "offset", "size",
                         "link", "info", "align", "entsize"), v), index=i, name="")

    sections = [sh(i) for i in range(e_shnum)]
    st = sections[e_shstrndx]
    blob = data[st["offset"]:st["offset"] + st["size"]]
    for s in sections:
        n = s["name_off"]
        s["name"] = blob[n:blob.find(b"\x00", n)].decode("utf-8", "replace") if 0 <= n < len(blob) else ""

    symtabs = []
    for s in sections:
        if s["type"] not in (SHT_SYMTAB, SHT_DYNSYM) or s["entsize"] < 24:
            continue
        strtab = sections[s["link"]]
        strs = data[strtab["offset"]:strtab["offset"] + strtab["size"]]
        entries = []
        for j in range(s["size"] // s["entsize"]):
            o = s["offset"] + j * s["entsize"]
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(end + "IBBHQQ", data, o)
            nm = strs[st_name:strs.find(b"\x00", st_name)].decode("utf-8", "replace") if st_name < len(strs) else ""
            entries.append({
                "name": nm,
                "bind": BIND.get(st_info >> 4, str(st_info >> 4)),
                "vis": VIS.get(st_other & 3, str(st_other & 3)),
                "type": STYPE.get(st_info & 0xF, str(st_info & 0xF)),
                "shndx": st_shndx,
                "value": st_value, "size": st_size,
                "defined": st_shndx != SHN_UNDEF,
                "section_offset": s["offset"],
            })
        symtabs.append({"table": s["name"], "type": "dynsym" if s["type"] == SHT_DYNSYM else "symtab", "entries": entries})
    return {"e_type": e_type, "e_machine": e_machine, "symtabs": symtabs}


def main():
    data = SYMS.read_bytes()
    info = parse_elf(data)
    sym = next(t for t in info["symtabs"] if t["type"] == "symtab")
    dyn = next(t for t in info["symtabs"] if t["type"] == "dynsym")

    result = {
        "experiment": "FAEE P0 / E3 symbol extraction",
        "engine_revision": ENGINE,
        "unstripped_lib": str(SYMS),
        "apis": {},
    }
    hdr = "%-30s %-8s %-7s %-8s %-12s %-12s %s" % (
        "API", "bind", "type", "defined", "value", "size", "fingerprint32")
    print(hdr)
    print("-" * len(hdr))
    for api in APIS:
        matches = [e for e in sym["entries"] if e["name"] == api and e["defined"]]
        if not matches:
            print("%-30s %s" % (api, "NOT FOUND in .symtab (可能被 LTO/ICF 消除)"))
            result["apis"][api] = {"found": False}
            continue
        e = matches[0]
        off = e["section_offset"] + e["value"]  # st_value 是 vaddr；对 ET_DYN 首段 vaddr==offset 的 .text 可用
        # 更稳妥：在文件里按 vaddr->offset 查找含该地址的 PT_LOAD；这里符号版 .text vaddr==offset
        fp = data[off:off + 32].hex()
        result["apis"][api] = {
            "found": True,
            "bind": e["bind"], "vis": e["vis"], "type": e["type"],
            "value": hex(e["value"]), "size": e["size"],
            "first32": fp,
        }
        print("%-30s %-8s %-7s %-8s 0x%-10x %-12d %s" % (
            api, e["bind"], e["type"], str(e["defined"]), e["value"], e["size"], fp[:24] + "..."))

    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n报告已写入:", OUT)


if __name__ == "__main__":
    main()
