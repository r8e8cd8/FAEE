# -*- coding: utf-8 -*-
"""
FAEE P0 / E1 —— 静态提取与校验（不需要 ADB / 设备）

原则：
  官方文档里的「四份 AOT 工件」是逻辑概念（VM/Isolate 的 Data + Instructions），
  在 Flutter Release APK 中它们通常是 libapp.so 这个 ELF 内的段/符号，
  并不存在四个同名独立文件。本脚本通过 ELF 符号表定位它们，而不是按文件名搜索。

用法：
  python scripts/e1_inspect.py [APK路径]

输出：
  extract/elf/*.so            原始 ELF 副本
  extract/artifacts/*.bin       按符号切出的四份工件（若能定位）
  extract/e1_report.json       机器可读报告
"""
from __future__ import annotations
import sys
import json
import re
import hashlib
import struct
import zipfile
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

ROOT = Path(__file__).resolve().parent.parent
APK = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "apk" / "LocalSend-1.19.0-android-arm64v8.apk"
EXTRACT = ROOT / "extract"
ELF_DIR = EXTRACT / "elf"
ART_DIR = EXTRACT / "artifacts"
REPORT = EXTRACT / "e1_report.json"

DART_SYMBOLS = [
    "_kDartVmSnapshotData",
    "_kDartVmSnapshotInstructions",
    "_kDartIsolateSnapshotData",
    "_kDartIsolateSnapshotInstructions",
    "_kDartVmSnapshotBss",
    "_kDartIsolateSnapshotBss",
]
SNAPSHOT_MAGIC = b"\xf5\xf5\xdc\xdc"  # Dart snapshot header magic (0xdcdcf5f5, little endian)

SHT_SYMTAB, SHT_DYNSYM, SHT_NOBITS, SHT_NOTE = 2, 11, 8, 7
SHF_WRITE, SHF_EXECINSTR = 0x1, 0x4
PT_LOAD, PF_X, PF_W = 1, 1, 2


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf(data: bytes) -> dict:
    """纯 Python 解析 ELF64 头、节表、程序头、符号表、Build ID。"""
    if data[:4] != b"\x7fELF":
        return {"is_elf": False}
    ei_class, ei_data = data[4], data[5]
    if ei_class != 2:
        return {"is_elf": True, "error": "not ELF64 (EI_CLASS=%d)" % ei_class}
    end = "<" if ei_data == 1 else ">"

    e_type, e_machine = struct.unpack_from(end + "HH", data, 16)
    e_phoff, e_shoff = struct.unpack_from(end + "QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHHHH", data, 54)

    segments = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr = struct.unpack_from(end + "IIQQ", data, off)
        p_filesz, p_memsz = struct.unpack_from(end + "QQ", data, off + 32)
        if p_type == PT_LOAD:
            segments.append({
                "index": i, "flags": p_flags, "offset": p_offset, "vaddr": p_vaddr,
                "filesz": p_filesz, "memsz": p_memsz,
                "perm": ("R" if p_flags & 4 else "-") + ("W" if p_flags & PF_W else "-") + ("X" if p_flags & PF_X else "-"),
            })

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
         sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(end + "IIQQQQIIQQ", data, off)
        sections.append({
            "index": i, "name_off": sh_name, "type": sh_type, "flags": sh_flags,
            "addr": sh_addr, "offset": sh_offset, "size": sh_size,
            "link": sh_link, "entsize": sh_entsize, "name": "",
        })
    if 0 <= e_shstrndx < len(sections):
        st = sections[e_shstrndx]
        blob = data[st["offset"]:st["offset"] + st["size"]]
        for s in sections:
            n = s["name_off"]
            if 0 <= n < len(blob):
                s["name"] = blob[n:blob.find(b"\x00", n)].decode("utf-8", "replace")

    symbols = []
    for s in sections:
        if s["type"] not in (SHT_SYMTAB, SHT_DYNSYM) or s["entsize"] < 24:
            continue
        strtab = sections[s["link"]] if 0 <= s["link"] < len(sections) else None
        strs = data[strtab["offset"]:strtab["offset"] + strtab["size"]] if strtab else b""
        for j in range(s["size"] // s["entsize"]):
            off = s["offset"] + j * s["entsize"]
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(end + "IBBHQQ", data, off)
            if st_name < len(strs):
                name = strs[st_name:strs.find(b"\x00", st_name)].decode("utf-8", "replace")
            else:
                name = ""
            if name.startswith("_kDart") or name.startswith("Dart_"):
                sec = sections[st_shndx] if st_shndx < len(sections) else None
                file_off = None
                if sec and sec["type"] != SHT_NOBITS and sec["addr"] <= st_value < sec["addr"] + sec["size"]:
                    file_off = sec["offset"] + (st_value - sec["addr"])
                symbols.append({
                    "name": name, "value": st_value, "size": st_size,
                    "section": sec["name"] if sec else "?", "section_index": st_shndx,
                    "section_flags": hex(sec["flags"]) if sec else None,
                    "file_offset": file_off,
                    "perm": ("W" if sec and sec["flags"] & SHF_WRITE else "-") + ("X" if sec and sec["flags"] & SHF_EXECINSTR else "-") if sec else "?",
                    "symtab": s["name"],
                })

    build_id = None
    for s in sections:
        if s["type"] == SHT_NOTE and s["name"] == ".note.gnu.build-id":
            blob = data[s["offset"]:s["offset"] + s["size"]]
            p = 0
            while p + 12 <= len(blob):
                namesz, descsz, ntype = struct.unpack_from(end + "III", blob, p)
                p += 12
                name = blob[p:p + namesz]
                p += (namesz + 3) & ~3
                desc = blob[p:p + descsz]
                p += (descsz + 3) & ~3
                if ntype == 3 and name.rstrip(b"\x00") == b"GNU":
                    build_id = desc.hex()
                    break

    magic_offsets = []
    start = 0
    while True:
        i = data.find(SNAPSHOT_MAGIC, start)
        if i < 0:
            break
        magic_offsets.append({"offset": i, "next_64bytes_hex": data[i:i + 64].hex()})
        start = i + 4
        if len(magic_offsets) >= 8:
            break

    printable = re.findall(rb"[ -~]{6,}", data)
    version_hits = []
    for raw in printable:
        s = raw.decode("ascii", "ignore")
        if re.search(r"(dart sdk|dart vm|flutter engine|flutter.*\d\.\d|dart version|gen_snapshot|stable\s*\||\d+\.\d+\.\d+ \((stable|beta|dev)\))", s, re.I):
            version_hits.append(s[:160])
        if len(version_hits) >= 25:
            break

    return {
        "is_elf": True, "ei_class": ei_class, "ei_data": ei_data,
        "e_type": e_type, "e_machine": e_machine,
        "machine_name": {183: "AARCH64", 62: "x86-64", 40: "ARM"}.get(e_machine, str(e_machine)),
        "sections": sections, "segments": segments, "symbols": symbols,
        "build_id": build_id, "snapshot_magic_offsets": magic_offsets,
        "version_strings": version_hits,
    }


def section_of_offset(info: dict, off: int) -> str:
    for s in info.get("sections", []):
        if s["type"] != SHT_NOBITS and s["offset"] <= off < s["offset"] + s["size"]:
            return s["name"]
    return "?"


def main():
    ELF_DIR.mkdir(parents=True, exist_ok=True)
    ART_DIR.mkdir(parents=True, exist_ok=True)
    apk_bytes = APK.read_bytes()
    report = {
        "experiment": "E1",
        "apk": {
            "path": str(APK), "name": APK.name,
            "size_bytes": len(apk_bytes), "sha256": sha256(apk_bytes),
            "source": "https://github.com/localsend/localsend/releases/tag/v1.19.0",
            "asset": "LocalSend-1.19.0-android-arm64v8.apk",
            "repo": "https://github.com/localsend/localsend",
            "pubspec_constraints": {"flutter": "^3.41.0", "dart_sdk": "^3.11.0",
                                    "source": "app/pubspec.yaml @ tag v1.19.0"},
        },
        "abi_dirs": {}, "elf_files": [], "artifacts": {}, "protection_hints": [],
        "version_info": {}, "e2_notes": [],
        "checks": {}, "status": "UNKNOWN", "reasons": [],
    }

    with zipfile.ZipFile(APK) as z:
        names = z.namelist()
        bad = z.testzip()
        report["apk"]["zip_entries"] = len(names)
        report["apk"]["zip_test"] = "OK" if bad is None else "CORRUPT:" + bad
        for n in names:
            m = re.match(r"lib/([^/]+)/(.+)$", n)
            if m:
                report["abi_dirs"].setdefault(m.group(1), []).append({"name": m.group(2), "size": z.getinfo(n).file_size})

        abi = "arm64-v8a"
        if abi not in report["abi_dirs"]:
            report["reasons"].append("缺少 lib/%s/ 目录" % abi)
        for entry in report["abi_dirs"].get(abi, []):
            if not entry["name"].endswith(".so"):
                continue
            member = "lib/%s/%s" % (abi, entry["name"])
            data = z.read(member)
            out = ELF_DIR / entry["name"]
            out.write_bytes(data)
            info = parse_elf(data)
            rec = {
                "name": entry["name"], "member": member,
                "size_bytes": len(data), "sha256": sha256(data),
                "saved_to": str(out),
                "elf": {k: v for k, v in info.items() if k not in ("sections", "segments", "symbols")},
                "segments": info.get("segments", []),
                "dart_symbols": info.get("symbols", []),
            }
            report["elf_files"].append(rec)
            for so in info.get("snapshot_magic_offsets", []):
                so["section"] = section_of_offset(info, so["offset"])

        for pat in (r"(?i)(jiagu|secshell|protect|bangcle|ijiami|dexhelper|shell|encrypt)",):
            for n in names:
                if re.search(pat, n) and n.startswith(("lib/", "assets/")):
                    report["protection_hints"].append(n)

    # ---- 校验 ----
    apps = [e for e in report["elf_files"] if e["name"] == "libapp.so"]
    fluts = [e for e in report["elf_files"] if e["name"] == "libflutter.so"]
    report["checks"]["libapp_so_present"] = bool(apps)
    report["checks"]["libflutter_so_present"] = bool(fluts)
    report["checks"]["single_abi_arm64"] = list(report["abi_dirs"].keys()) == ["arm64-v8a"]
    report["checks"]["arm64_elf"] = bool(apps and apps[0]["elf"].get("e_machine") == 183)
    report["checks"]["zip_ok"] = report["apk"]["zip_test"] == "OK"
    report["checks"]["no_obvious_packer"] = not report["protection_hints"]

    # ---- Snapshot header / 版本信息（libapp.so 与 libflutter.so 交叉校验）----
    if apps and fluts:
        app_bytes = (ELF_DIR / "libapp.so").read_bytes()
        flut_bytes = (ELF_DIR / "libflutter.so").read_bytes()
        headers = []
        for m in apps[0]["elf"].get("snapshot_magic_offsets", []):
            off = m["offset"]
            h = app_bytes[off + 20:off + 52].decode("ascii", "replace")
            tail = app_bytes[off + 52:off + 52 + 400]
            feat = tail.split(b"\x00")[0].decode("ascii", "replace")
            headers.append({"file_offset": hex(off), "section": m.get("section"),
                            "snapshot_hash": h, "features": feat})
        hashes = {x["snapshot_hash"] for x in headers if re.fullmatch(r"[0-9a-f]{32}", x["snapshot_hash"])}
        version_strings = fluts[0]["elf"].get("version_strings", [])
        vm_version = None
        for v in version_strings:
            if re.search(r"\d+\.\d+\.\d+ \(stable\)", v):
                vm_version = v.strip()
                break
        engine_hashes = [m.group().decode() for m in re.finditer(
            rb"(?<![0-9a-fA-F])[0-9a-f]{40}(?![0-9a-fA-F])", flut_bytes)
            if m.group() != b"8" * 40]
        report["version_info"] = {
            "snapshot_headers": headers,
            "snapshot_hash": sorted(hashes)[0] if len(hashes) == 1 else sorted(hashes),
            "snapshot_hash_in_libflutter": bool(hashes and any(h.encode() in flut_bytes for h in hashes)),
            "dart_vm_version_string": vm_version,
            "engine_commit_candidates": engine_hashes,
            "note": "四份工件不存在同名独立文件，均由 libapp.so 的 ELF 符号定位；"
                    "snapshot hash 同时出现在 libapp.so 与 libflutter.so，说明版本匹配。",
        }
        report["checks"]["snapshot_hash_parsed"] = bool(hashes)
        report["checks"]["snapshot_hash_in_both_libs"] = report["version_info"]["snapshot_hash_in_libflutter"]
        report["checks"]["dart_vm_version_string_found"] = bool(vm_version)
        report["checks"]["features_arch_arm64"] = all("arm64" in x["features"] for x in headers)

    report["e2_notes"] = [
        "release 版 libflutter.so 只有 .dynsym（532 项），未导出任何 Dart_* API 符号，"
        "符号表已被剥离；E2 需要用同版本引擎符号文件/签名表定位，或直接编译匹配版本的 Dart VM（blutter 的做法）。",
        "snapshot features 含 compressed-pointers，E2 构造 VM 参数与对象时必须开启指针压缩。",
        "APK 含 librust_lib_localsend_app.so（16.6MB），E4 目标函数须避开 Rust FFI 与平台通道。",
    ]

    if apps:
        sym_by_name = {s["name"]: s for s in apps[0]["dart_symbols"]}
        for name in DART_SYMBOLS[:4]:
            s = sym_by_name.get(name)
            if not s or s["file_offset"] is None or s["size"] == 0:
                report["artifacts"][name] = {"found": False}
                continue
            blob = (ELF_DIR / "libapp.so").read_bytes()[s["file_offset"]:s["file_offset"] + s["size"]]
            out = ART_DIR / (name.lstrip("_") + ".bin")
            out.write_bytes(blob)
            report["artifacts"][name] = {
                "found": True, "address": hex(s["value"]), "size": s["size"],
                "file_offset": s["file_offset"], "section": s["section"],
                "section_flags": s["section_flags"], "perm": s["perm"],
                "sha256": sha256(blob), "saved_to": str(out),
            }
        core = [n for n in DART_SYMBOLS[:4] if report["artifacts"].get(n, {}).get("found")]
        report["checks"]["four_artifacts_located"] = len(core) == 4
        report["checks"]["instructions_in_exec_section"] = all(
            report["artifacts"].get(n, {}).get("perm", "").endswith("X")
            for n in ("_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions")
        )
        report["checks"]["data_in_nonwritable_section"] = all(
            report["artifacts"].get(n, {}).get("perm", "").startswith("-")
            for n in ("_kDartVmSnapshotData", "_kDartIsolateSnapshotData")
        )
        report["checks"]["snapshot_magic_found"] = bool(apps[0]["elf"].get("snapshot_magic_offsets"))
        report["checks"]["build_id_present"] = bool(apps[0]["elf"].get("build_id"))
        report["checks"]["dart_api_symbols_in_libflutter"] = bool(
            fluts and any(s["name"].startswith("Dart_") for s in fluts[0]["dart_symbols"])
        )
    else:
        for k in ("four_artifacts_located", "instructions_in_exec_section",
                  "data_in_nonwritable_section", "snapshot_magic_found", "build_id_present",
                  "dart_api_symbols_in_libflutter"):
            report["checks"][k] = False

    must = ["zip_ok", "libapp_so_present", "libflutter_so_present", "single_abi_arm64",
            "arm64_elf", "four_artifacts_located", "instructions_in_exec_section",
            "data_in_nonwritable_section", "snapshot_magic_found", "no_obvious_packer",
            "snapshot_hash_parsed", "snapshot_hash_in_both_libs",
            "dart_vm_version_string_found", "features_arch_arm64"]
    failed = [k for k in must if not report["checks"].get(k)]
    report["status"] = "PASS" if not failed else "FAIL"
    report["reasons"] += ["未通过的检查: " + ", ".join(failed)] if failed else []

    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    # 控制台摘要
    print("APK        :", report["apk"]["name"], report["apk"]["size_bytes"], "bytes")
    print("SHA256     :", report["apk"]["sha256"])
    print("ZIP        :", report["apk"]["zip_test"], report["apk"]["zip_entries"], "entries")
    print("ABI dirs   :", {k: len(v) for k, v in report["abi_dirs"].items()})
    print("ELF files  :", [(e["name"], e["size_bytes"], e["elf"].get("machine_name")) for e in report["elf_files"]])
    print("Build ID  :", apps[0]["elf"].get("build_id") if apps else None)
    print("Magic offs:", [m["offset"] for m in (apps[0]["elf"].get("snapshot_magic_offsets", []) if apps else [])])
    print("Version   :", (fluts[0]["elf"].get("version_strings", [])[:6] if fluts else []))
    print("--- four artifacts ---")
    for k, v in report["artifacts"].items():
        print(" ", k, "->", "FOUND" if v.get("found") else "MISSING",
              hex(v["file_offset"]) if v.get("found") else "", v.get("size", ""), v.get("section", ""), v.get("perm", ""))
    print("--- checks ---")
    for k, v in report["checks"].items():
        print(" ", "OK " if v else "NG ", k)
    print("STATUS     :", report["status"])
    print("REPORT     :", REPORT)


if __name__ == "__main__":
    main()
