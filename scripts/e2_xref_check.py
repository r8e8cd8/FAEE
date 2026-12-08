# -*- coding: utf-8 -*-
"""
FAEE P0 / E2-0 步骤 3 —— 把符号版 .symtab 中的 Dart API 地址，
交叉验证到 APK stripped libflutter.so：
  - 地址是否落在可执行 PT_LOAD 内
  - 由 .text 节换算文件偏移
  - 全函数体机器码 SHA256 是否一致（而非只看地址相同）
输出：extract/e2_step3_xref.json
"""
from __future__ import annotations
import sys, json, hashlib, struct
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

ROOT = Path(__file__).resolve().parent.parent
A = ROOT / "extract" / "elf" / "libflutter.so"
B = ROOT / "host" / "ref" / "libflutter_symbols.so"
S1 = ROOT / "extract" / "e2_step1_symtab.json"
S2 = ROOT / "extract" / "e2_step2_binary.json"
OUT = ROOT / "extract" / "e2_step3_xref.json"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def text_info(data):
    end = "<" if data[5] == 1 else ">"
    e_shoff, = struct.unpack_from(end + "Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 58)

    def sh(i):
        return dict(zip(("name_off", "type", "flags", "addr", "offset", "size",
                         "link", "info", "align", "entsize"),
                        struct.unpack_from(end + "IIQQQQIIQQ", data, e_shoff + i * e_shentsize)))
    secs = [sh(i) for i in range(e_shnum)]
    st = secs[e_shstrndx]
    names = data[st["offset"]:st["offset"] + st["size"]]
    for s in secs:
        n = s["name_off"]
        s["name"] = names[n:names.find(b"\x00", n)].decode("utf-8", "replace")
    text = next(s for s in secs if s["name"] == ".text")
    loads = []
    e_phoff, = struct.unpack_from(end + "Q", data, 32)
    e_phentsize, e_phnum = struct.unpack_from(end + "HH", data, 54)
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        pt, pf, po, pv = struct.unpack_from(end + "IIQQ", data, o)
        pfsz, pmsz = struct.unpack_from(end + "QQ", data, o + 32)
        if pt == 1:
            loads.append({"flags": pf, "offset": po, "vaddr": pv, "filesz": pfsz, "memsz": pmsz})
    return text, loads


def main():
    a, b = A.read_bytes(), B.read_bytes()
    s1, s2 = json.loads(S1.read_text(encoding="utf-8")), json.loads(S2.read_text(encoding="utf-8"))
    text_a, loads_a = text_info(a)
    text_b, loads_b = text_info(b)

    def resolve(data, text, loads, value, size):
        off = text["offset"] + (value - text["addr"])
        seg = next((l for l in loads if l["vaddr"] <= value < l["vaddr"] + l["memsz"]
                    and (l["flags"] & 1)), None)  # PF_X
        blob = data[off:off + (size if size else 64)]
        return {
            "file_offset": hex(off),
            "in_exec_pt_load": bool(seg),
            "exec_segment": {"vaddr": hex(seg["vaddr"]), "filesz": seg["filesz"],
                            "offset": hex(seg["offset"])} if seg else None,
            "first_16_bytes": blob[:16].hex(),
            "full_body_sha256": sha(blob) if size else None,
            "full_body_size": size,
        }

    result = {
        "step": "E2-0 step3: cross validation of symbol addresses",
        "prerequisite": {
            "build_id_match": s2["comparison"]["build_id_match"],
            "pt_load_match": s2["comparison"]["pt_load_match"],
            "text_sha256_match": s2["comparison"]["text_sha256_match"],
        },
        "apis": {},
        "Dart_SetVMFlags": {
            "in_symtab": False, "in_dynsym": False,
            "raw_name_only_in_debug": True,
            "source_has_function": "dart_api_impl.cc:1188 DART_EXPORT char* Dart_SetVMFlags",
            "engine_callsite": "dart_vm.cc:431 char* flags_error = Dart_SetVMFlags(...)",
            "inference": "合理推断：LTO/ICF/--gc-sections 将其内联进调用点后消除独立符号，"
                          "仅在 DWARF 中残留名字。无法按符号地址定位；是否能在调用点或"
                          "Dart_Initialize 内替代设置 flags 尚待实验。",
        },
    }

    print("prerequisite:", result["prerequisite"])
    print("%-28s %-12s %-10s %-10s %-10s" % ("API", "value", "off", "exec", "body_hash_eq"))
    for api, rec in s1["apis"].items():
        se = rec["symtab_entries"]
        if not se:
            result["apis"][api] = {"found": False, "note": "无符号，无法静态定位"}
            continue
        e = se[0]
        value = int(e["value"], 16) if isinstance(e["value"], str) else e["value"]
        size = e["size"]
        ra, rb = resolve(a, text_a, loads_a, value, size), resolve(b, text_b, loads_b, value, size)
        eq = ra["first_16_bytes"] == rb["first_16_bytes"] and (
            ra["full_body_sha256"] == rb["full_body_sha256"])
        result["apis"][api] = {
            "found": True, "value": e["value"], "size": size,
            "section": e["section"], "bind": e["bind"], "vis": e["vis"], "type": e["type"],
            "apk_stripped": ra, "symbols_unstripped": rb,
            "machine_code_identical": eq,
            "conclusion": "ELF证实：同一构建产物中，符号版记录的虚拟地址在剥离版对应文件偏移处"
                          "存在字节完全一致的完整函数体，可据此静态定位该函数" if eq else
                          "尚待实验：机器码不一致，不能直接认定对应",
        }
        print("%-28s %-12s %-10s %-10s %-10s" % (
            api, e["value"], ra["file_offset"],
            "YES" if ra["in_exec_pt_load"] else "NO", "YES" if eq else "NO"))

    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved:", OUT)


if __name__ == "__main__":
    main()
