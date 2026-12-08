"""U2 步骤 5 前置：LocalSend libflutter.so / libapp.so 静态 ELF 审计。

输出 JSON 报告：ELF 头、Program Header LOAD 段、动态符号（导入/导出）、
重定位计数、DT_NEEDED 依赖。只读，不修改任何文件。
"""
from __future__ import annotations
import json
import sys

from elftools.elf.elffile import ELFFile


def inspect(path):
    out = {"path": path}
    with open(path, "rb") as f:
        elf = ELFFile(f)
        assert elf.header["e_ident"]["EI_CLASS"] == "ELFCLASS64", "must be ELF64"
        assert elf.header["e_machine"] == "EM_AARCH64", "must be AArch64"
        out["type"] = elf.header["e_type"]
        out["entry"] = elf.header["e_entry"]

        loads = []
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                loads.append({
                    "vaddr": seg["p_vaddr"], "memsz": seg["p_memsz"],
                    "filesz": seg["p_filesz"], "flags": seg["p_flags"],
                })
        out["load_segments"] = loads

        needed, imports, exports = [], [], []
        dyn = elf.get_section_by_name(".dynamic")
        if dyn:
            for tag in dyn.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    needed.append(tag.needed)
        dsymtab = elf.get_section_by_name(".dynsym")
        if dsymtab:
            for sym in dsymtab.iter_symbols():
                if sym.name and sym["st_shndx"] == "SHN_UNDEF":
                    imports.append(sym.name)
                elif sym.name and sym["st_size"] > 0:
                    exports.append(sym.name)
        out["dt_needed"] = needed
        out["imports"] = imports
        out["exports"] = exports

        relocs = {}
        for sec in elf.iter_sections():
            if sec.header["sh_type"] in ("SHT_RELA", "SHT_REL"):
                relocs[sec.name] = sec.num_relocations()
        out["relocations"] = relocs
    return out


def main():
    report = {p: inspect(p) for p in sys.argv[1:]}
    for p, r in report.items():
        print(f"\n=== {p} ===")
        print(f"  type={r['type']} entry=0x{r['entry']:x}")
        print(f"  LOAD segments: {len(r['load_segments'])}")
        for s in r["load_segments"]:
            print(f"    vaddr=0x{s['vaddr']:x} memsz=0x{s['memsz']:x} flags={s['flags']:o}")
        print(f"  DT_NEEDED: {r['dt_needed']}")
        print(f"  imports: {len(r['imports'])}  exports: {len(r['exports'])}")
        print(f"  relocations: {r['relocations']}")
        # 关键 Dart 快照符号
        for name in ("_kDartVmSnapshotData", "_kDartVmSnapshotInstructions",
                     "_kDartIsolateSnapshotData", "_kDartIsolateSnapshotInstructions"):
            if name in r["exports"]:
                print(f"  dart-snapshot-export: {name}")
    with open("unicorn_poc/u2_out/u2_elf_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("\nreport -> unicorn_poc/u2_out/u2_elf_report.json")


if __name__ == "__main__":
    main()
