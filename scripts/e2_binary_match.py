# -*- coding: utf-8 -*-
"""
FAEE P0 / E2-0 步骤 2 —— 判定 APK stripped libflutter.so 与官方 symbols.zip
中未剥离 libflutter.so 是否为同一构建产物的「剥离版 / 符号版」。

输出：extract/e2_step2_binary.json
"""
from __future__ import annotations
import sys, json, struct, hashlib
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

ROOT = Path(__file__).resolve().parent.parent
A = ROOT / "extract" / "elf" / "libflutter.so"          # APK 内剥离版
B = ROOT / "host" / "ref" / "libflutter_symbols.so"   # 官方符号版
OUT = ROOT / "extract" / "e2_step2_binary.json"

SHT_DYNSYM, SHT_NOTE, SHT_DYNAMIC, SHT_NOBITS = 11, 7, 6, 8
PT_LOAD = 1
DT_SONAME, DT_NEEDED, DT_FLAGS_1 = 14, 1, 0x6FFFFFFB


def sha(b):
    return hashlib.sha256(b).hexdigest()


def parse(data: bytes):
    end = "<" if data[5] == 1 else ">"
    e_type, e_machine = struct.unpack_from(end + "HH", data, 16)
    e_phoff, e_shoff = struct.unpack_from(end + "QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHHHH", data, 54)

    def sh(i):
        o = e_shoff + i * e_shentsize
        v = struct.unpack_from(end + "IIQQQQIIQQ", data, o)
        d = dict(zip(("name_off", "type", "flags", "addr", "offset", "size",
                      "link", "info", "align", "entsize"), v), index=i, name="")
        return d

    secs = [sh(i) for i in range(e_shnum)]
    st = secs[e_shstrndx]
    names = data[st["offset"]:st["offset"] + st["size"]]
    for s in secs:
        n = s["name_off"]
        s["name"] = names[n:names.find(b"\x00", n)].decode("utf-8", "replace") if 0 <= n < len(names) else ""

    loads = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        pt, pf, po, pv = struct.unpack_from(end + "IIQQ", data, o)
        pfsz, pmsz = struct.unpack_from(end + "QQ", data, o + 32)
        if pt == PT_LOAD:
            loads.append({"index": i, "flags": pf, "offset": po, "vaddr": pv,
                          "filesz": pfsz, "memsz": pmsz,
                          "perm": ("R" if pf & 4 else "-") + ("W" if pf & 2 else "-") + ("X" if pf & 1 else "-")})

    build_id = None
    for s in secs:
        if s["type"] == SHT_NOTE and "build-id" in s["name"]:
            blob = data[s["offset"]:s["offset"] + s["size"]]
            p = 0
            while p + 12 <= len(blob):
                nsz, dsz, ntype = struct.unpack_from(end + "III", blob, p)
                p += 12
                nm = blob[p:p + nsz]
                p += (nsz + 3) & ~3
                desc = blob[p:p + dsz]
                p += (dsz + 3) & ~3
                if ntype == 3 and nm.rstrip(b"\x00") == b"GNU":
                    build_id = desc.hex()
                    break

    dynsym = next((s for s in secs if s["type"] == SHT_DYNSYM), None)
    dyn_names = []
    if dynsym:
        strs_sec = secs[dynsym["link"]]
        strs = data[strs_sec["offset"]:strs_sec["offset"] + strs_sec["size"]]
        es = dynsym["entsize"] or 24
        for j in range(dynsym["size"] // es):
            o = dynsym["offset"] + j * es
            st_name = struct.unpack_from(end + "I", data, o)[0]
            nm = strs[st_name:strs.find(b"\x00", st_name)].decode("utf-8", "replace") if st_name < len(strs) else ""
            dyn_names.append(nm)

    soname = None
    dyn = next((s for s in secs if s["type"] == SHT_DYNAMIC), None)
    if dyn:
        strs_sec = secs[dyn["link"]]
        strs = data[strs_sec["offset"]:strs_sec["offset"] + strs_sec["size"]]
        es = dyn["entsize"] or 16
        for j in range(dyn["size"] // es):
            tag, val = struct.unpack_from(end + "qQ", data, dyn["offset"] + j * es)
            if tag == DT_SONAME and val < len(strs):
                soname = strs[val:strs.find(b"\x00", val)].decode("utf-8", "replace")
                break

    key_secs = {}
    for s in secs:
        if s["name"] in (".text", ".rodata", ".data", ".dynsym", ".dynstr", ".bss", ".eh_frame", ".gnu.hash"):
            blob = b"" if s["type"] == SHT_NOBITS else data[s["offset"]:s["offset"] + s["size"]]
            key_secs[s["name"]] = {
                "addr": hex(s["addr"]), "offset": hex(s["offset"]), "size": s["size"],
                "flags": hex(s["flags"]), "type": s["type"],
                "sha256": sha(blob) if blob else None,
            }

    return {
        "size": len(data), "sha256": sha(data),
        "e_type": e_type, "e_machine": e_machine, "ei_class": data[4], "ei_data": data[5],
        "build_id": build_id, "soname": soname,
        "pt_load": loads, "dynsym_count": len(dyn_names),
        "dynsym_names_sha256": sha("\n".join(dyn_names).encode()),
        "key_sections": key_secs,
    }


def main():
    a, b = parse(A.read_bytes()), parse(B.read_bytes())
    loads_equal = [ {k: v for k, v in x.items() if k != "index"} for x in a["pt_load"] ] == \
                  [ {k: v for k, v in x.items() if k != "index"} for x in b["pt_load"] ]
    text_equal = a["key_sections"].get(".text", {}).get("sha256") == b["key_sections"].get(".text", {}).get("sha256")
    rodata_equal = a["key_sections"].get(".rodata", {}).get("sha256") == b["key_sections"].get(".rodata", {}).get("sha256")
    report = {
        "step": "E2-0 step2: binary identity",
        "apk_stripped": {"path": str(A), **a},
        "symbols_unstripped": {"path": str(B), **b},
        "comparison": {
            "build_id_match": a["build_id"] is not None and a["build_id"] == b["build_id"],
            "e_type_match": a["e_type"] == b["e_type"],
            "e_machine_match": a["e_machine"] == b["e_machine"],
            "pt_load_match": loads_equal,
            "dynsym_names_match": a["dynsym_names_sha256"] == b["dynsym_names_sha256"],
            "text_sha256_match": text_equal,
            "rodata_sha256_match": rodata_equal,
            "file_sha256_match": a["sha256"] == b["sha256"],
            "note": "file SHA256 必然不同（剥离版删除 .symtab/.debug）；若 Build ID + PT_LOAD + .text/.rodata 全一致，"
                    "则两文件是同一链接产物的剥离版与符号版，符号版 .symtab 地址可直接映射到剥离版。",
        },
    }
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("%-22s %-30s %-30s" % ("field", "APK stripped", "symbols.zip"))
    for f in ("size", "sha256", "e_type", "e_machine", "build_id", "soname", "dynsym_count"):
        print("%-22s %-30s %-30s" % (f, str(a[f])[:30], str(b[f])[:30]))
    print("%-22s %-30s %-30s" % (".text sha256", str(a["key_sections"][".text"]["sha256"])[:30],
                                  str(b["key_sections"][".text"]["sha256"])[:30]))
    print("--- comparison ---")
    for k, v in report["comparison"].items():
        if k != "note":
            print(" ", "OK " if v else "NG ", k)
    print("saved:", OUT)


if __name__ == "__main__":
    main()
