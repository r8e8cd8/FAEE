"""E2-B: 核查样本 libapp.so 的 ELF 布局与 AOT 快照符号。

只做静态解析，不加载、不执行、不修改 APK。
输出 extract/e2b_elf_layout.json
"""
from __future__ import annotations
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIBAPP = ROOT / "extract" / "elf" / "libapp.so"
OUT = ROOT / "extract" / "e2b_elf_layout.json"

SNAP_SYMBOLS = [
    "_kDartVmSnapshotData",
    "_kDartVmSnapshotInstructions",
    "_kDartIsolateSnapshotData",
    "_kDartIsolateSnapshotInstructions",
    "_kDartVmSnapshotBss",
    "_kDartIsolateSnapshotBss",
]

SHT = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA",
       5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL",
       11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY", 16: "PREINIT_ARRAY",
       17: "GROUP", 18: "SYMTAB_SHNDX", 0x6ffffff6: "GNU_HASH",
       0x6ffffffe: "GNU_VERNEED", 0x6fffffff: "GNU_VERSYM"}
STB = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}
STT = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE",
       5: "COMMON", 6: "TLS", 10: "GNU_IFUNC"}
STV = {0: "DEFAULT", 1: "INTERNAL", 2: "HIDDEN", 3: "PROTECTED"}


def main():
    d = LIBAPP.read_bytes()
    end = "<"
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
     e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
     e_shstrndx) = struct.unpack_from(end + "HHIQQQIHHHHHH", d, 16)

    phdrs = []
    for i in range(e_phnum):
        (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz,
         p_align) = struct.unpack_from(end + "IIQQQQQQ", d, e_phoff + i * e_phentsize)
        phdrs.append(dict(type=p_type, flags=p_flags, offset=p_offset,
                          vaddr=p_vaddr, filesz=p_filesz, memsz=p_memsz,
                          align=p_align,
                          perms=("R" if p_flags & 4 else "-") +
                                ("W" if p_flags & 2 else "-") +
                                ("X" if p_flags & 1 else "-")))
    loads = [p for p in phdrs if p["type"] == 1]

    shdrs = []
    for i in range(e_shnum):
        v = struct.unpack_from(end + "IIQQQQIIQQ", d, e_shoff + i * e_shentsize)
        shdrs.append(dict(zip(
            ("name_off", "type", "flags", "addr", "offset", "size",
             "link", "info", "align", "entsize"), v)))
    shstr = shdrs[e_shstrndx]
    strblob = d[shstr["offset"]:shstr["offset"] + shstr["size"]]

    def nm(off):
        e = strblob.find(b"\x00", off)
        return strblob[off:e if e >= 0 else len(strblob)].decode("utf8", "replace")

    for s in shdrs:
        s["name"] = nm(s["name_off"])

    def seg_of_vaddr(v):
        for p in loads:
            if p["vaddr"] <= v < p["vaddr"] + p["memsz"]:
                return p
        return None

    symtabs = {}
    for s in shdrs:
        if s["type"] not in (2, 11):
            continue
        strs = shdrs[s["link"]]
        sb = d[strs["offset"]:strs["offset"] + strs["size"]]
        syms = []
        for j in range(s["size"] // s["entsize"]):
            (no, info, other, shndx, value, size) = struct.unpack_from(
                end + "IBBHQQ", d, s["offset"] + j * s["entsize"])
            n = sb[no:sb.find(b"\x00", no)].decode("utf8", "replace")
            syms.append(dict(name=n, bind=STB.get(info >> 4, "?"),
                             type=STT.get(info & 15, "?"),
                             visibility=STV.get(other & 3, "?"),
                             shndx=shndx, value=value, size=size))
        symtabs[s["name"]] = syms

    # 关注符号在哪个表出现
    wanted = {}
    for target in SNAP_SYMBOLS:
        hits = {}
        for tname, syms in symtabs.items():
            for s in syms:
                if s["name"] == target:
                    seg = seg_of_vaddr(s["value"])
                    hits[tname] = dict(**s, segment_perms=seg["perms"] if seg else None,
                                      segment_vaddr=hex(seg["vaddr"]) if seg else None)
        wanted[target] = hits

    # 动态重定位节
    relocs = [dict(name=s["name"], type=SHT.get(s["type"], str(s["type"])),
                   size=s["size"], entsize=s["entsize"],
                   count=s["size"] // s["entsize"] if s["entsize"] else 0)
              for s in shdrs if s["type"] in (4, 9) or ".rel" in s["name"]]

    report = {
        "experiment": "E2-B ELF layout audit",
        "file": str(LIBAPP),
        "elf": dict(type="ET_DYN" if e_type == 3 else f"type={e_type}",
                    machine="EM_AARCH64" if e_machine == 183 else f"m={e_machine}",
                    entry=hex(e_entry), phnum=e_phnum, shnum=e_shnum),
        "pt_load": [{k: (hex(v) if k in ("offset", "vaddr") else v)
                     for k, v in p.items()} for p in loads],
        "sections": [dict(name=s["name"], type=SHT.get(s["type"], str(s["type"])),
                          addr=hex(s["addr"]), offset=hex(s["offset"]),
                          size=s["size"], align=s["align"],
                          flags=hex(s["flags"]))
                      for s in shdrs if s["name"]],
        "symbol_tables": {k: len(v) for k, v in symtabs.items()},
        "snapshot_symbols": wanted,
        "dynamic_relocation_sections": relocs,
    }
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("=== ELF header ===")
    print(" ", report["elf"])
    print("=== PT_LOAD ===")
    for p in loads:
        print(f"  off={p['offset']} vaddr={p['vaddr']} filesz={p['filesz']} "
              f"memsz={p['memsz']} perms={p['perms']} align={hex(p['align'])}")
    print("=== symbol tables ===", report["symbol_tables"])
    print("=== snapshot symbols ===")
    for k, v in wanted.items():
        print(f"  {k}: " + (", ".join(f"{t}:{s['bind']}/{s['type']}/"
                                      f"{s['visibility']} value={hex(s['value'])} "
                                      f"size={s['size']} seg={s['segment_perms']}"
                                      for t, s in v.items()) or "NOT FOUND"))
    print("=== dyn relocation sections ===", relocs)
    print("=== BSS-like sections ===")
    for s in shdrs:
        if s["type"] == 8 or "bss" in s["name"].lower():
            print(f"  {s['name']} type={SHT.get(s['type'])} addr={hex(s['addr'])} "
                  f"size={s['size']} flags={hex(s['flags'])}")
    print("saved:", OUT)


if __name__ == "__main__":
    main()
