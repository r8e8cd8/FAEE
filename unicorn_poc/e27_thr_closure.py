#!/usr/bin/env python3
"""E27b —— main body 调用链的 THR/PP 偏移依赖闭包(静态)。

E27 实测:main body 第一个 bl 目标 0x6c32a8 访问 [x26,#0x610],而 E25
的 THR 快照只有 0x200 字节 -> 读到 0 -> blr 跳飞。target_function.json
只记录了 body 自身直访的 thr_offsets=[0x48,0x78,0x250],漏掉了被调函数。

本脚本从 body 入口递归 bl 目标(限深),用 capstone detail 抽取每条
ldr/str 对 x26(THR)/x27(PP) 的偏移,得到:
  - 需要的最小 THR dump 长度(max_thr_off + 8)
  - 全部 THR/PP 偏移集合
  - 闭包规模(函数数/指令数/截断标记)
这是下次设备在线精确补 dump 的依据,避免盲目扩大到整段内存。

用法:
    py -3.12 unicorn_poc/e27_thr_closure.py analysis/billd/lib/arm64-v8a/libapp.so \
        --out unicorn_poc/e27_out/e27_closure.json --depth 3
"""
from __future__ import annotations
import argparse
import collections
import json
import os
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_MEM, ARM64_REG_X26, ARM64_REG_X27

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, PT_LOAD

BODY = 0x7BF780
MAX_FN_BYTES = 0x2000


def main():
    ap = argparse.ArgumentParser(description="E27b main body 依赖闭包静态扫描")
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/e27_out/e27_closure.json")
    ap.add_argument("--depth", type=int, default=3)
    ap.add_argument("--max-fns", type=int, default=400)
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)

    data = open(args.libapp, "rb").read()
    elf = Elf64(data)
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def va2off(va):
        for seg in elf.seg_by_type(PT_LOAD):
            if seg["vaddr"] <= va < seg["vaddr"] + seg["filesz"]:
                return seg["offset"] + va - seg["vaddr"]
        return None

    thr_offsets = set()
    pp_offsets = set()
    fn_bytes = {}
    call_edges = {}
    truncated = []
    visited = set()
    work = [(BODY, 0)]
    insn_count = 0

    while work and len(visited) < args.max_fns:
        va, depth = work.pop(0)
        if va in visited:
            continue
        visited.add(va)
        off = va2off(va)
        if off is None:
            continue
        code = data[off:off + MAX_FN_BYTES]
        edges = []
        n = 0
        for ins in md.disasm(code, va):
            n += 1
            insn_count += 1
            # 抽取 ldr/str 的 [x26,#imm] / [x27,#imm]
            if ins.mnemonic.startswith(("ldr", "str", "ldur", "stur")):
                for op in ins.operands:
                    if op.type == ARM64_OP_MEM:
                        base = op.mem.base
                        disp = op.mem.disp
                        if base == ARM64_REG_X26:
                            thr_offsets.add(disp if disp >= 0 else -disp)
                        elif base == ARM64_REG_X27:
                            pp_offsets.add(disp if disp >= 0 else -disp)
            # 收集 bl 目标 + blr/br 间接调用
            if ins.mnemonic == "bl":
                tgt = int(ins.op_str.strip().lstrip("#"), 16)
                edges.append(tgt)
                if depth < args.depth and tgt not in visited:
                    work.append((tgt, depth + 1))
            elif ins.mnemonic in ("blr", "br"):
                edges.append("INDIRECT:" + ins.op_str.strip())
            # 线性扫描到第一个 ret 就停(近似函数边界)
            if ins.mnemonic == "ret" and n > 1:
                break
        fn_bytes[hex(va)] = n
        call_edges[hex(va)] = edges
        if n >= MAX_FN_BYTES // 4:
            truncated.append(hex(va))

    max_thr = max(thr_offsets) if thr_offsets else 0
    max_pp = max(pp_offsets) if pp_offsets else 0
    report = dict(
        experiment="E27b: main body 调用链 THR/PP 偏移依赖闭包(静态)",
        root=hex(BODY), depth_limit=args.depth,
        summary=dict(functions=len(visited), instructions=insn_count,
                     truncated_fns=truncated[:20],
                     work_remaining=len(work)),
        thr_offsets=sorted(thr_offsets),
        pp_offsets=sorted(pp_offsets),
        required_thr_dump_len=hex(max_thr + 8) if thr_offsets else "0x0",
        required_pp_coverage=hex(max_pp + 8) if pp_offsets else "0x0",
        current_thr_dump_len=hex(0x200),
        gap=("THR dump 需从 0x200 扩大到至少 %s (max_thr_off=%s)" % (
            hex(max_thr + 8), hex(max_thr))) if max_thr >= 0x200 else
             "当前 0x200 已覆盖",
        call_edges=call_edges,
        fn_insn_count=fn_bytes,
    )
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("fns=%d insns=%d THR偏移=%d max=%s PP偏移=%d max=%s" % (
        len(visited), insn_count, len(thr_offsets), hex(max_thr),
        len(pp_offsets), hex(max_pp)))
    print("需要 THR dump >= %s, 当前 0x200" % report["required_thr_dump_len"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
