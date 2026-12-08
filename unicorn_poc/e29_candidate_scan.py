#!/usr/bin/env python3
"""E29 —— 在现有 E25/E26 快照覆盖范围内筛选可端到端回放的真实函数。

背景:
  E27 证明 main body(0x7bf780) 卡在被调函数访问 THR+0x610,而 E25 的
  THR 快照只有 0x200 字节。设备离线无法重取,硬啃 main body 无意义。

思路:
  E27b 已静态扫描出 277 个真实函数(从 main body 调用链)。对每个函数
  重新做函数级依赖分析,筛出满足下列条件的候选——这些函数用现有快照
  就能完整回放,是任务 #87 "依赖 PP/dispatch 的真实函数端到端" 的可行目标:

    1. 直接访问 PP(x27) —— 真正依赖对象池,不是纯整数函数
    2. 调用闭包内 THR(x26) 最大偏移 < 0x200 —— 现有快照覆盖
    3. 调用闭包内无 blr/br 间接调用 —— 不需要 THR entrypoint/dispatch 展开
    4. 闭包规模小(函数数 <= 8, 指令 <= 300) —— 可验证

输出 e29_out/e29_candidates.json,按"PP 依赖强度 + 闭包简洁度"排序。
"""
from __future__ import annotations
import argparse
import json
import os
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_MEM, ARM64_REG_X26, ARM64_REG_X27

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, PT_LOAD

MAX_FN_BYTES = 0x2000
CURRENT_THR_LEN = 0x200
CURRENT_PP_LEN = 0x20000


def main():
    ap = argparse.ArgumentParser(description="E29 可回放函数候选筛选")
    ap.add_argument("libapp")
    ap.add_argument("--closure", default="unicorn_poc/e27_out/e27_closure.json")
    ap.add_argument("--out", default="unicorn_poc/e29_out/e29_candidates.json")
    ap.add_argument("--max-fns", type=int, default=8)
    ap.add_argument("--max-insns", type=int, default=300)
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

    graph = json.load(open(args.closure, encoding="utf-8"))
    edges = graph["call_edges"]  # {"0xADDR": [int | "INDIRECT:..."]}

    # 函数级依赖分析(缓存)
    dep_cache = {}

    def analyze(va_hex):
        if va_hex in dep_cache:
            return dep_cache[va_hex]
        va = int(va_hex, 16)
        off = va2off(va)
        d = dict(insns=0, pp=[], thr=[], indirect=0, direct=[],
                 truncated=False)
        if off is not None:
            for ins in md.disasm(data[off:off + MAX_FN_BYTES], va):
                d["insns"] += 1
                if ins.mnemonic.startswith(("ldr", "str", "ldur", "stur")):
                    for op in ins.operands:
                        if op.type == ARM64_OP_MEM:
                            if op.mem.base == ARM64_REG_X27:
                                d["pp"].append(op.mem.disp)
                            elif op.mem.base == ARM64_REG_X26:
                                d["thr"].append(op.mem.disp)
                if ins.mnemonic == "bl":
                    try:
                        d["direct"].append(hex(int(ins.op_str.strip().lstrip("#"), 16)))
                    except ValueError:
                        pass
                elif ins.mnemonic in ("blr", "br"):
                    d["indirect"] += 1
                if ins.mnemonic == "ret" and d["insns"] > 1:
                    break
            if d["insns"] >= MAX_FN_BYTES // 4:
                d["truncated"] = True
        dep_cache[va_hex] = d
        return d

    def closure(root_hex, max_fns):
        """BFS 计算调用闭包聚合依赖。"""
        seen = set()
        work = [root_hex]
        agg = dict(fns=0, insns=0, pp=set(), thr=set(), indirect=0,
                   missing=[], truncated=[])
        while work and len(seen) <= max_fns:
            cur = work.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            d = analyze(cur)
            agg["fns"] += 1
            agg["insns"] += d["insns"]
            agg["pp"].update(d["pp"])
            agg["thr"].update(d["thr"])
            agg["indirect"] += d["indirect"]
            if d["truncated"]:
                agg["truncated"].append(cur)
            for nxt in d["direct"]:
                if nxt not in seen and len(work) < max_fns * 4:
                    work.append(nxt)
            # e27 图里的边也纳入(可能比线性扫描到 ret 更完整)
            for e in edges.get(cur, []):
                if isinstance(e, int):
                    h = hex(e)
                    if h not in seen and len(work) < max_fns * 4:
                        work.append(h)
        agg["missing"] = sorted(seen - set(edges))
        return agg

    candidates = []
    for fn_hex in sorted(edges, key=lambda x: int(x, 16)):
        a = closure(fn_hex, args.max_fns)
        if not a["pp"]:
            continue  # 必须依赖 PP
        max_thr = max((x for x in a["thr"] if x >= 0), default=-1)
        max_pp = max((x for x in a["pp"] if x >= 0), default=-1)
        # 负偏移(ldur [x27,#-n])按绝对值保守处理
        min_thr = min((x for x in a["thr"] if x < 0), default=0)
        min_pp = min((x for x in a["pp"] if x < 0), default=0)
        within_thr = max_thr + 8 <= CURRENT_THR_LEN and -min_thr <= CURRENT_THR_LEN
        within_pp = max_pp + 8 <= CURRENT_PP_LEN and -min_pp <= CURRENT_PP_LEN
        if not within_thr or not within_pp:
            continue
        if a["indirect"] > 0:
            continue  # 间接调用需要 entrypoint/dispatch 展开,留待设备在线
        if a["fns"] > args.max_fns or a["insns"] > args.max_insns:
            continue
        own = analyze(fn_hex)
        if not own["pp"]:
            continue  # 根函数本身必须直接依赖 PP(不是仅被调函数依赖)
        score = len(own["pp"]) * 10 + a["fns"] * 2 - a["insns"] / 50.0
        candidates.append(dict(
            entry=fn_hex,
            score=round(score, 3),
            own=dict(insns=own["insns"], pp_offsets=sorted(own["pp"]),
                     thr_offsets=sorted(own["thr"])),
            closure=dict(fns=a["fns"], insns=a["insns"],
                         pp_offsets=sorted(a["pp"]),
                         thr_offsets=sorted(a["thr"]),
                         max_thr=max_thr, max_pp=max_pp),
        ))
    candidates.sort(key=lambda c: -c["score"])

    report = dict(
        experiment="E29: 现有 E25/E26 快照覆盖范围内可端到端回放的真实函数",
        source_closure=args.closure,
        filters=dict(require_direct_pp=True, thr_limit=hex(CURRENT_THR_LEN),
                     pp_limit=hex(CURRENT_PP_LEN), no_indirect=True,
                     max_fns=args.max_fns, max_insns=args.max_insns),
        scanned=len(edges), candidates=len(candidates),
        candidate_list=candidates[:40],
    )
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("扫描 %d 函数, 候选 %d" % (len(edges), len(candidates)))
    for c in candidates[:12]:
        print("  %s score=%.1f insns=%d pp=%s thr=%s closure=%dfn/%dinsn" % (
            c["entry"], c["score"], c["own"]["insns"],
            [hex(x) for x in c["own"]["pp_offsets"][:5]],
            [hex(x) for x in c["own"]["thr_offsets"][:5]],
            c["closure"]["fns"], c["closure"]["insns"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
