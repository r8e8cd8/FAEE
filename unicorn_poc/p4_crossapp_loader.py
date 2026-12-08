#!/usr/bin/env python3
"""P4 部分验证：AOT 加载器对第二个 App（LocalSend）的跨 App 适配能力。

只验证 ELF/PT_LOAD 映射与内存逐字节一致，不宣称函数执行或业务语义。
设备离线，LocalSend 没有真机入口绑定，不猜函数入口。
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fae_engine import Engine, LOAD_BASE  # noqa: E402
from e16_elf_loader import PT_LOAD  # noqa: E402


def dart_version_from_bytes(data):
    for needle in (b"3.11.5", b"3.10.8", b"3.7.2", b"3.14.0", b"3.6.2"):
        if needle in data:
            return needle.decode()
    return None


def app_label(libapp_path):
    """从 libapp.so 路径推断 App 名，避免展示硬编码成 LocalSend。"""
    parts = [p for p in os.path.normpath(libapp_path).replace("\\", "/").split("/") if p]
    for i, part in enumerate(parts):
        if part.lower() in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86"):
            if i >= 2:
                return parts[i - 2]  # analysis/<app>/lib/<abi>/libapp.so
            if i >= 1:
                return parts[i - 1]
    return os.path.basename(libapp_path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/p4_out")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    en = Engine(args.libapp)
    segments = []
    for p in en.loader.elf.seg_by_type(PT_LOAD):
        base = LOAD_BASE + p["vaddr"]
        got = bytes(en.uc.mem_read(base, p["filesz"]))
        want = en.loader.data[p["offset"]:p["offset"] + p["filesz"]]
        segments.append({
            "vaddr": hex(p["vaddr"]), "filesz": hex(p["filesz"]),
            "memsz": hex(p["memsz"]), "flags": p["flags"],
            "bytes_match": got == want,
        })
    syms = {s["name"]: hex(s["value"]) for s in en.loader.elf.dynsyms()
            if s["name"].startswith("_kDart")}
    data = open(args.libapp, "rb").read()
    report = {
        "experiment": "P4 部分：任意 Flutter App 的 AOT 加载器适配",
        "app": app_label(args.libapp), "abi": "arm64-v8a",
        "libapp_sha256": hashlib.sha256(data).hexdigest(),
        "dart_version_hint": dart_version_from_bytes(data),
        "load_base": hex(LOAD_BASE),
        "segments": segments,
        "snapshot_symbols": syms,
        "checks": {
            "all_pt_load_bytes_match": all(s["bytes_match"] for s in segments),
            "has_instructions_symbol": any("Instructions" in k for k in syms),
            "has_snapshot_data_symbol": any("Data" in k for k in syms),
        },
        "limits": [
            "只验证加载器，不执行任何被测 App 函数",
            "无真机入口绑定；按 E17 教训不静态猜入口",
            "RuntimeContext 的 PP/dispatch/对象池仍按 BilldDesk 口径，未做本 App 版本适配",
        ],
    }
    report["passed"] = all(report["checks"].values())
    out = os.path.join(args.out, "p4_crossapp_loader.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("PASS" if report["passed"] else "FAIL", "segments=", len(segments))
    for k, v in report["checks"].items():
        print(" ", k, "ok" if v else "FAIL")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
