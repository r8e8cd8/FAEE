#!/usr/bin/env python3
"""从 .vm.json 生成 Dart 3.6.2（eBay Motors）版真机 C 探针。

原因：faee_host.c 把 3.11.5 的 VM API / snapshot / flag / sentinel / DLRT / 初始化指纹
全部硬编码；人工逐项改 3000 行源码易错且无法复核。本脚本逐项替换并断言命中次数，
生成物写到构建目录（不入库），源码本身不改。

用法：
  python gen_ebay_probe.py --vm-json ../../flutter-aot-inspector/profiles/ebay-arm64.vm.json \
      --src faee_host.c --out-dir /tmp/faee_ebay_build
"""
from __future__ import annotations
import argparse
import json
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def hx(v):
    return "0x%x" % int(str(v), 0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vm-json", required=True)
    ap.add_argument("--src", default=os.path.join(HERE, "faee_host.c"))
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()

    with open(a.vm_json, encoding="utf-8") as f:
        vm = json.load(f)
    with open(a.src, encoding="utf-8") as f:
        src = f.read()

    os.makedirs(a.out_dir, exist_ok=True)
    api = vm["vm_api_offsets"]
    snap = vm["snapshot_symbols"]
    flags = vm["flags"]
    sent = vm["sentinels"]
    dlrt = vm["dlrt_slots"]

    # 1) VM_SYMS / APP_SYMS：逐个替换 `{ "NAME", 0x... },`
    replaced = []
    for name, off in list(api.items()) + list(snap.items()):
        pat = re.compile(r'(\{\s*"' + re.escape(name) + r'"\s*,\s*)0x[0-9a-fA-F]+(\s*\})')
        src, n = pat.subn(lambda m: m.group(1) + hx(off) + m.group(2), src)
        if n != 1:
            raise SystemExit(f"VM_SYMS/APP_SYMS 替换失败 {name}: 命中 {n} 次")
        replaced.append((name, hx(off)))

    # 2) flags
    for key, cname in [
        ("initialized_", "FLAGS_INITIALIZED_ADDR"),
        ("precompiled_mode", "FLAG_PRECOMPILED_MODE_ADDR"),
        ("interpret_irregexp", "FLAG_INTERPRET_IRREGEXP_ADDR"),
    ]:
        pat = re.compile(r'(static const uintptr_t ' + cname + r'\s*=\s*)0x[0-9a-fA-F]+(;)')
        src, n = pat.subn(lambda m: m.group(1) + hx(flags[key]) + m.group(2), src)
        if n != 1:
            raise SystemExit(f"flag 替换失败 {cname}: 命中 {n} 次")

    # 3) null sentinel（7 处静态常量）
    pat = re.compile(r'(static const uintptr_t NULL_SENTINEL\s*=\s*)0x[0-9a-fA-F]+')
    src, n = pat.subn(lambda m: m.group(1) + hx(sent["null_"]), src)
    if n != 7:
        raise SystemExit(f"NULL_SENTINEL 应命中 7 处，实际 {n}")

    # 4) DLRT_ADDR[3]
    m = re.search(r'static const uintptr_t DLRT_ADDR\[3\] = \{(.*?)\};', src, re.S)
    if not m:
        raise SystemExit("找不到 DLRT_ADDR[3]")
    new_block = "static const uintptr_t DLRT_ADDR[3] = {\n" + ",\n".join(
        "    %s /* %s */" % (hx(dlrt[i]), ["DLRT_GetFfiCallbackMetadata",
                                        "DLRT_ExitTemporaryIsolate",
                                        "DLRT_ExitIsolateGroupBoundIsolate"][i])
        for i in range(3)) + "\n};"
    src = src[:m.start()] + new_block + src[m.end():]

    # 5) Dart_Initialize 前 32 字节指纹
    fp = vm["dart_init_first32"]
    if len(fp) != 64:
        raise SystemExit("dart_init_first32 不是 64 个 hex 字符")
    fp_lines = "\n".join("    " + ",".join("0x" + fp[i:i + 2]
                        for i in range(j, j + 8, 2)) + ","
                        for j in range(0, 64, 8))
    m = re.search(r'static const uint8_t DART_INIT_FIRST32\[32\] = \{(.*?)\};', src, re.S)
    if not m:
        raise SystemExit("找不到 DART_INIT_FIRST32")
    src = src[:m.start()] + "static const uint8_t DART_INIT_FIRST32[32] = {\n" + fp_lines + "\n};" + src[m.end():]

    # 6) dart_api.h 的 version 宏：沿用同名头文件内容，仅改宏值（3.6.2=8）
    hdr_src = os.path.join(HERE, "..", "ref", "dart_api_3.11.5.h")
    hdr_dst = os.path.join(a.out_dir, "dart_api_3.11.5.h")
    with open(hdr_src, encoding="utf-8") as f:
        hdr = f.read()
    hdr, n = re.subn(r'(#define DART_INITIALIZE_PARAMS_CURRENT_VERSION \(0x)00000009(\))',
                     r'\g<1>00000008\2', hdr)
    if n != 1:
        raise SystemExit(f"dart_api version 宏替换失败: {n}")
    with open(hdr_dst, "w", encoding="utf-8", newline="\n") as f:
        f.write(hdr)

    out_c = os.path.join(a.out_dir, "faee_host.c")
    with open(out_c, "w", encoding="utf-8", newline="\n") as f:
        f.write(src)

    print(f"[gen] profile={vm['profile_id']} api={len(api)} snap={len(snap)} dlrt={len(dlrt)}")
    print(f"[gen] null={hx(sent['null_'])} flags="
          + "/".join(hx(flags[k]) for k in ("initialized_", "precompiled_mode", "interpret_irregexp")))
    print(f"[gen] InitializeParams version=8（dart-lang/sdk 3.6.2 dart_api.h）")
    print(f"[gen] wrote {out_c} + {hdr_dst}")


if __name__ == "__main__":
    sys.exit(main())
