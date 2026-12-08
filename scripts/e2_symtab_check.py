# -*- coding: utf-8 -*-
"""
FAEE P0 / E2-0 步骤 1 —— 官方 symbols.zip 中 Dart API 符号可用性核查（纯静态）

输出：
  host/ref/libflutter_symbols.so      解压出的未剥离 libflutter.so
  extract/e2_step1_symtab.json       机器可读结果
"""
from __future__ import annotations
import sys, json, struct, zipfile, shutil
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

ROOT = Path(__file__).resolve().parent.parent
REF = ROOT / "host" / "ref"
ZIP = REF / "symbols_android-arm64-release.zip"
SYMS = REF / "libflutter_symbols.so"
OUT = ROOT / "extract" / "e2_step1_symtab.json"
ENGINE = "42d3d75a56efe1a2e9902f52dc8006099c45d937"

APIS = [
    "Dart_Initialize", "Dart_SetVMFlags", "Dart_CreateIsolateGroup",
    "Dart_EnterIsolate", "Dart_ExitIsolate", "Dart_ShutdownIsolate",
    "Dart_Invoke", "Dart_NewStringFromCString", "Dart_NewInteger",
    "Dart_NewBoolean",
]

SHT_SYMTAB, SHT_DYNSYM, SHT_DYNAMIC, SHT_RELA, SHT_REL, SHT_RELR = 2, 11, 6, 4, 9, 19
SHT_GNU_VERSYM, SHT_GNU_VERDEF, SHT_GNU_VERNEED = 0x6FFFFFFF, 0x6FFFFFFD, 0x6FFFFFFE
SHN_UNDEF, SHN_ABS, SHN_COMMON, SHN_XINDEX = 0, 0xFFF1, 0xFFF2, 0xFFFF

BIND = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE"}
VIS = {0: "DEFAULT", 1: "INTERNAL", 2: "HIDDEN", 3: "PROTECTED"}
STYPE = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE", 5: "COMMON", 6: "TLS", 10: "GNU_IFUNC"}


def extract_lib():
    if not SYMS.exists():
        with zipfile.ZipFile(ZIP) as z:
            name = [n for n in z.namelist() if n.endswith("libflutter.so")][0]
            with z.open(name) as src, open(SYMS, "wb") as dst:
                shutil.copyfileobj(src, dst)
    return SYMS.read_bytes()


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
    if e_shnum == 0 and sections:
        e_shnum = sections[0]["size"]
        sections = [sh(i) for i in range(e_shnum)]
    if e_shstrndx == SHN_XINDEX and sections:
        e_shstrndx = sections[0]["link"]
    st = sections[e_shstrndx]
    blob = data[st["offset"]:st["offset"] + st["size"]]
    for s in sections:
        n = s["name_off"]
        s["name"] = blob[n:blob.find(b"\x00", n)].decode("utf-8", "replace") if 0 <= n < len(blob) else ""

    ph = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr = struct.unpack_from(end + "IIQQ", data, o)
        p_filesz, p_memsz = struct.unpack_from(end + "QQ", data, o + 32)
        ph.append({"type": p_type, "flags": p_flags, "offset": p_offset,
                   "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz})

    # version indices per dynsym entry
    versym = {}
    for s in sections:
        if s["type"] == SHT_GNU_VERSYM:
            n = s["size"] // 2
            versym = [struct.unpack_from(end + "H", data, s["offset"] + 2 * i)[0] for i in range(n)]
            break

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
            sec = sections[st_shndx] if 0 <= st_shndx < len(sections) else None
            entries.append({
                "index": j, "name": nm,
                "bind": BIND.get(st_info >> 4, str(st_info >> 4)),
                "vis": VIS.get(st_other & 3, str(st_other & 3)),
                "type": STYPE.get(st_info & 0xF, str(st_info & 0xF)),
                "shndx": st_shndx,
                "section": sec["name"] if sec else ("ABS" if st_shndx == SHN_ABS else "UNDEF" if st_shndx == SHN_UNDEF else "?"),
                "value": st_value, "size": st_size,
                "defined": st_shndx != SHN_UNDEF,
                "version_index": versym[j] if s["type"] == SHT_DYNSYM and j < len(versym) else None,
            })
        symtabs.append({"table": s["name"], "type": "dynsym" if s["type"] == SHT_DYNSYM else "symtab",
                         "count": len(entries), "entries": entries})

    # dynamic relocations referencing dynsym symbols
    relocs = {}
    for s in sections:
        if s["type"] not in (SHT_RELA, SHT_REL, SHT_RELR) or s["type"] == SHT_RELR:
            continue
        linked = sections[s["link"]] if 0 <= s["link"] < len(sections) else None
        if not linked or linked["type"] != SHT_DYNSYM:
            continue
        dyn = next((t for t in symtabs if t["type"] == "dynsym" and t["table"] == linked["name"]), None)
        if not dyn:
            continue
        entsize = s["entsize"] or (24 if s["type"] == SHT_RELA else 16)
        for j in range(s["size"] // entsize):
            o = s["offset"] + j * entsize
            r_offset, r_info = struct.unpack_from(end + "QQ", data, o)
            idx = r_info >> 32
            if 0 <= idx < len(dyn["entries"]):
                nm = dyn["entries"][idx]["name"]
                if nm:
                    relocs.setdefault(nm, {"count": 0, "sections": set(), "types": set()})
                    relocs[nm]["count"] += 1
                    relocs[nm]["sections"].add(s["name"])
                    relocs[nm]["types"].add(r_info & 0xFFFFFFFF)
    for v in relocs.values():
        v["sections"] = sorted(v["sections"])
        v["types"] = sorted(v["types"])

    return {"e_type": e_type, "e_machine": e_machine, "sections": sections,
            "phdrs": ph, "symtabs": symtabs, "relocs": relocs}


def main():
    data = extract_lib()
    info = parse_elf(data)
    dyn = next(t for t in info["symtabs"] if t["type"] == "dynsym")
    sym = next((t for t in info["symtabs"] if t["type"] == "symtab"), None)

    result = {
        "step": "E2-0 step1: symbol availability",
        "engine_revision": ENGINE,
        "symbols_zip": str(ZIP),
        "unstripped_lib": str(SYMS),
        "unstripped_size": len(data),
        "elf": {"e_type": info["e_type"], "e_machine": info["e_machine"]},
        "symtabs": [{"table": t["table"], "type": t["type"], "count": t["count"]} for t in info["symtabs"]],
        "all_Dart_names_in_dynsym": sorted({e["name"] for e in dyn["entries"] if e["name"].startswith("Dart_")}),
        "all_Dart_names_in_symtab": sorted({e["name"] for e in sym["entries"] if e["name"].startswith("Dart_")}) if sym else [],
        "apis": {},
    }

    print("symtabs:", [(t["table"], t["type"], t["count"]) for t in info["symtabs"]])
    print("Dart_* names: dynsym=%d symtab=%d" % (
        len(result["all_Dart_names_in_dynsym"]), len(result["all_Dart_names_in_symtab"])))
    print()
    hdr = "%-28s %-8s %-8s %-9s %-8s %-7s %-10s %-12s" % (
        "API", "dynsym", "symtab", "bind", "vis", "type", "section", "value")
    print(hdr)
    for api in APIS:
        de = [e for e in dyn["entries"] if e["name"] == api]
        se = [e for e in sym["entries"] if e["name"] == api] if sym else []
        rec = {
            "in_dynsym": bool(de), "in_symtab": bool(se),
            "dynsym_entries": [{k: (hex(v) if k == "value" else v) for k, v in e.items()} for e in de],
            "symtab_entries": [{k: (hex(v) if k == "value" else v) for k, v in e.items()} for e in se],
            "dynamic_relocations": info["relocs"].get(api),
        }
        d = de[0] if de else (se[0] if se else None)
        if d:
            rec["dlsym_callable"] = bool(de and d["defined"] and d["bind"] in ("GLOBAL", "WEAK", "GNU_UNIQUE")
                                         and d["vis"] in ("DEFAULT", "PROTECTED") and d["type"] in ("FUNC", "GNU_IFUNC"))
            rec["dlsym_reason"] = ("在 .dynsym 中定义且 GLOBAL/WEAK + DEFAULT/PROTECTED + FUNC"
                                   if rec["dlsym_callable"] else
                                   "未出现在 .dynsym，或 bind/visibility/type 不满足动态解析条件")
            print("%-28s %-8s %-8s %-9s %-8s %-7s %-10s %-12s" % (
                api, "YES" if de else "-", "YES" if se else "-",
                d["bind"], d["vis"], d["type"], d["section"][:10], hex(d["value"])))
        else:
            rec["dlsym_callable"] = False
            rec["dlsym_reason"] = "符号未找到"
            print("%-28s %-8s %-8s %-9s %-8s %-7s %-10s %-12s" % (api, "-", "-", "-", "-", "-", "-", "-"))
        result["apis"][api] = rec

    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print()
    print("dlsym callable APIs:", [k for k, v in result["apis"].items() if v["dlsym_callable"]])
    print("saved:", OUT)


if __name__ == "__main__":
    main()
