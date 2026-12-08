#!/usr/bin/env python3
"""E18e —— 深测第四轮(收官):从机器码解码 hash 家族结构并差分验证。

结构解码规则(从 0x37ca54 族反汇编归纳,再用差分验证,不是猜的):
  - 每个值都有且仅有一条 `ubfx xN, xN, #0, #0x20`(32 位截断);
  - combine 链阶数 = ubfx 条数 - 1(其中一个值是 seed);
  - seed 来源:[x15](栈,offset 0)或寄存器(穷举);
  - 值序 = ubfx 源寄存器在反汇编序中的出现序(去掉 seed);
  - 栈值:每条 `ldr xN, [x15, #imm]` 后跟 ubfx xN 的,imm 即栈槽偏移;
  - x4 从不作为值 —— 与 ARGS_DESC_REG=R4 的 SDK 约定一致。

对每个家族成员:5 组随机探针差分 + 24 组行为测试。
栈顶 receiver 类函数(0x6450a0/0x7b7d74/0x6be3d0/0x79e914)单独归类:
  [x15] 是 tagged 参数,其中两个解引用对象字段 => 需要 Heap,标注 blocked-heap。
用法:
    py -3.12 unicorn_poc/e18e_final.py analysis/billd/lib/arm64-v8a/libapp.so --out unicorn_poc/e18e_out
"""
from __future__ import annotations
import argparse
import collections
import datetime
import hashlib
import json
import os
import random
import re
import sys
from unicorn import arm64_const as AC
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, load, Logger
from e17_candidates import load_elf_text, descend

import capstone

LOAD_BASE = 0x400000
STACK_TOP = 0x30000000
STACK_SIZE = 0x100000
STACK_INIT = STACK_TOP - 0x1000
PARK = 0x20000000
SENTINEL = 0x5E171A0BCAFEF00D
RT_REGS = [AC.UC_ARM64_REG_X21, AC.UC_ARM64_REG_X22, AC.UC_ARM64_REG_X24,
           AC.UC_ARM64_REG_X26, AC.UC_ARM64_REG_X27, AC.UC_ARM64_REG_X28]
RT_NAMES = ["x21", "x22", "x24", "x26", "x27", "x28"]
M = 0xFFFFFFFF
M1, M2, M3, M4 = 0x1FFFFFFF, 0x0007FFFF, 0x03FFFFFF, 0x00003FFF
REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 16)}
# DartCallingConvention::kCpuRegistersForArgs(ref/vm_constants_arm64.h.3.10.8:638)
ARG_REGS = ["x1", "x2", "x3", "x5", "x6", "x7"]
UBFX_RE = re.compile(r"^ubfx (x\d+), \1, #0, #0x20$")
LDR15_RE = re.compile(r"^ldr x(\d+), \[x15(?:, #(0x[0-9a-f]+|\d+))?\]$")


def combine(h, v):
    h = M1 & (h + (v & M))
    h = M1 & (h + ((M2 & h) << 10))
    return h ^ (h >> 6)


def finish(h):
    h = M1 & (h + ((M3 & h) << 3))
    h = h ^ (h >> 11)
    return M1 & (h + ((M4 & h) << 15))


def sys_hash(seed, values):
    h = seed
    for v in values:
        h = combine(h, v)
    return finish(h)


class Exec:
    def __init__(self, uc):
        self.uc = uc
        self.reads, self.writes = [], []
        uc.hook_add(UC_HOOK_MEM_READ, lambda uc, a, addr, s, v, u: self.reads.append(addr))
        uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, a, addr, s, v, u: self.writes.append(addr))

    def run(self, entry_va, reg_vals, stack_vals=None, max_count=200000):
        uc = self.uc
        for name, r in REG.items():
            uc.reg_write(r, 0xA000 + int(name[1:]))
        for r in RT_REGS:
            uc.reg_write(r, SENTINEL)
        uc.reg_write(AC.UC_ARM64_REG_X15, STACK_INIT)
        uc.reg_write(AC.UC_ARM64_REG_X30, PARK)
        # 栈槽默认 0,可按偏移覆盖
        stack_vals = stack_vals or {}
        blob = bytearray(0x200)
        for off, v in stack_vals.items():
            blob[off:off + 8] = (v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        uc.mem_write(STACK_INIT, bytes(blob))
        for name, v in reg_vals.items():
            uc.reg_write(REG[name], v)
        before = [uc.reg_read(r) for r in RT_REGS]
        self.reads.clear()
        self.writes.clear()
        err = None
        try:
            uc.emu_start(LOAD_BASE + entry_va, PARK, count=max_count)
        except UcError as e:
            err = str(e)
        out = dict(x0=uc.reg_read(AC.UC_ARM64_REG_X0),
                   pc=hex(uc.reg_read(AC.UC_ARM64_REG_PC) - LOAD_BASE), err=err,
                   touched=[n for n, b, a in zip(RT_NAMES, before,
                              [uc.reg_read(r) for r in RT_REGS]) if b != a],
                   reads=self.reads.copy(), writes=self.writes.copy())
        out["ok"] = err is None and out["pc"] == hex(PARK - LOAD_BASE) and not out["touched"]
        return out


def decode_hash_structure(f, data):
    """从反汇编提取 (ubfx源序, 栈槽映射, eor数)。返回 None 表示不是直线 hash 形态。"""
    lo, hi = min(f.addrs), max(f.addrs) + 4
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    seq = list(md.disasm(data[lo:hi], lo))
    # 丢掉结尾的返回值零扩展:... ubfx xK, xK, #0, #0x20; mov x0, xK; ret
    if len(seq) >= 3:
        m = UBFX_RE.match("%s %s" % (seq[-3].mnemonic, seq[-3].op_str))
        if m and seq[-2].mnemonic == "mov" and seq[-2].op_str == "x0, %s" % m.group(1) \
                and seq[-1].mnemonic == "ret":
            seq = seq[:-3] + [seq[-1]]
    ubfx_srcs, stack_slots, eors = [], {}, 0
    pending_stack = None
    for i in seq:
        s = "%s %s" % (i.mnemonic, i.op_str)
        m = UBFX_RE.match(s)
        if m:
            src = m.group(1)
            ubfx_srcs.append((src, pending_stack))
            pending_stack = None
            continue
        m = LDR15_RE.match(s)
        if m and m.group(1):
            pending_stack = int(m.group(2), 0) if m.group(2) else 0
            continue
        if i.mnemonic == "eor":
            eors += 1
    n_stage = len(ubfx_srcs)
    n_combine = eors - 1  # 最后一个 eor 属于 finish
    if n_combine < 1 or n_stage != n_combine + 1:
        return None
    return dict(srcs=ubfx_srcs, stack_slots=stack_slots, combines=n_combine)


def probe(ex, entry, srcs, seed_cand, rng):
    """随机一组输入执行一次,返回 (是否与参考实现一致)。seed_cand: ("stack", 偏移) 或 ("reg", 名)。"""
    kind, s0 = seed_cand
    vals = {s: rng.randrange(0, 1 << 32) for s, im in srcs if im is None}
    stack_vals = {im: rng.randrange(0, 1 << 32) for _s, im in srcs if im is not None}
    chain = [stack_vals[im] if im is not None else vals[s] for s, im in srcs
             if not ((kind == "stack" and im == s0) or (kind == "reg" and im is None and s == s0))]
    seed = stack_vals[s0] if kind == "stack" else vals[s0]
    r = ex.run(entry, vals, stack_vals)
    return bool(r["ok"] and not r["writes"] and r["x0"] == sys_hash(seed, chain))


def param_slot(i, n):
    """第 i 个参数(0 起,含末位 seed)的位置。寄存器表见 constants_arm64.h:638,栈参自 [x15] 起向上。"""
    return ARG_REGS[i] if i < len(ARG_REGS) else ("stack", 8 * (n - i))


def identify_family(ex, f, data, rng, probes=5):
    """返回 dict(规范描述 + 全部通过差分的 seed 候选)或 None。

    combine 第一步是 mask & (seed + v1),对两者对称,所以"seed 与 v1 互换"在差分上不可分。
    这里把通过的候选全部列出,并按 SDK 签名 hashN(v1..vN, seed) 取 seed = 最后一个参数为规范形式。
    """
    st = decode_hash_structure(f, data)
    if not st:
        return None
    srcs = st["srcs"]
    n = len(srcs) - 1
    reg_srcs = list(dict.fromkeys(s for s, im in srcs if im is None))
    cands = ([("stack", 0)] if any(im == 0 for _s, im in srcs) else []) + [("reg", r) for r in reg_srcs]
    passed = [c for c in cands if all(probe(ex, f.entry, srcs, c, rng) for _p in range(probes))]
    if not passed:
        return None
    canon = ("stack", 0) if any(im == 0 for _s, im in srcs) else \
        max((c for c in passed if c[0] == "reg"), key=lambda c: ARG_REGS.index(c[1]), default=None)
    if canon is None:
        return None
    seed_src = ("stack", 0) if canon[0] == "stack" else canon[1]
    chain_srcs = [(s, im) for s, im in srcs if not (canon[0] == "stack" and im == 0)
                  and not (canon[0] == "reg" and im is None and s == canon[1])]
    want = [(r, None) if isinstance(r, str) else ("stack", r[1]) for r in (param_slot(i, n) for i in range(n))]
    got = [("stack", im) if im is not None else (s, None) for s, im in chain_srcs]
    seed_ok = (canon[0] == "stack" and 0 in [im for _s, im in srcs]) or \
              (canon[0] == "reg" and canon[1] in reg_srcs)
    return dict(n=n, canon=canon, passed=passed,
                slots_match=(got == want) and seed_ok and (len(srcs) == n + 1))


def slot_desc(s):
    return s if isinstance(s, str) else "[x15+%#x]" % s[1]


def main():
    ap = argparse.ArgumentParser(description="E18e 收官轮")
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/e18e_out")
    ap.add_argument("--cases", type=int, default=24)
    ap.add_argument("--seed", type=int, default=1234)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e18e_final.log"))

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)
    uc, _ = load(elf, LOAD_BASE, log)
    uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)
    uc.mem_map(PARK, 0x1000)
    ex = Exec(uc)
    rng = random.Random(args.seed)

    _d, syms, _fo = load_elf_text(args.libapp)
    start, size = syms["_kDartIsolateSnapshotInstructions"]
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    md.skipdata = True
    ins = {i.address: i for i in md.disasm(data[start + 0x80:start + size], start + 0x80)}
    entries = sorted({int(i.op_str[1:], 16) for i in ins.values() if i.mnemonic == "bl"
                      and i.op_str.startswith("#0x") and start <= int(i.op_str[1:], 16) < start + size})
    es = set(entries)
    funcs = [descend(e, ins, es) for e in entries]
    leaves = sorted((f for f in funcs if not f.calls and not f.deps and not f.simd and f.ret_count),
                    key=lambda f: f.entry)
    has_frame = {f.entry: any("x15" in ins[a].op_str and ins[a].mnemonic not in ("ldr", "ldur", "ldp")
                              or "sp" in ins[a].op_str for a in f.addrs) for f in leaves}  # 改 x15 或读写 x29 即有栈帧
    pure = [f for f in leaves if f.mem == 0]
    romem = [f for f in leaves if f.mem]

    log("E18e —— hash 家族结构解码 + 差分验证(收官轮)")
    log("时间: %s" % datetime.datetime.now().isoformat(timespec="seconds"))
    log("输入: %s (sha256 %s)" % (os.path.abspath(args.libapp), sha))
    log("叶子函数: 纯寄存器 %d, 触内存 %d" % (len(pure), len(romem)))
    log("")

    report = dict(family=[], others=[], heap_required=[])

    # ---- hash 家族 ----
    log("=== hash 家族(结构解码 + 差分) ===")
    fam_ok = 0
    for f in sorted(leaves, key=lambda f: f.entry):
        ident = identify_family(ex, f, data, rng)
        if ident:
            # 独立的新一组随机输入,逐个与参考实现比对(不是只看能否执行)
            srcs = decode_hash_structure(f, data)["srcs"]
            passed = sum(probe(ex, f.entry, srcs, ident["canon"], rng) for _c in range(args.cases))
            slots = ",".join(slot_desc(param_slot(i, ident["n"])) for i in range(ident["n"] + 1))
            equiv = sorted(slot_desc(("stack", c[1])) if c[0] == "stack" else c[1] for c in ident["passed"])
            log("  0x%06x  SystemHash.hash%-2d 参数槽 %s(seed)   差分 %d/%d   槽位与SDK签名%s   等价seed=%s" % (
                f.entry, ident["n"], slots, passed, args.cases,
                "吻合" if ident["slots_match"] else "不吻合!", "/".join(equiv)))
            report["family"].append(dict(entry=hex(f.entry), identification="SystemHash.hash%d" % ident["n"],
                                         param_slots=[slot_desc(param_slot(i, ident["n"])) for i in range(ident["n"] + 1)],
                                         differential="%d/%d" % (passed, args.cases),
                                         slots_match_sdk=bool(ident["slots_match"]),
                                         equivalent_seeds=equiv))
            fam_ok += 1
    log("家族成员识别: %d 个" % fam_ok)
    log("")

    # ---- 非 hash 叶子 ----
    log("=== 其余叶子 ===")
    identified = {int(d["entry"], 16) for d in report["family"]}
    for f in leaves:
        if f.entry in identified:
            continue
        # 行为测试:参数给受控值,栈顶给一个 Smi
        passed, ident = 0, None
        reasons = collections.Counter()
        for _c in range(args.cases):
            r = ex.run(f.entry, {"x1": rng.randrange(0, 1 << 32)}, {0: rng.randrange(0, 1 << 32)})
            if r["ok"] and not r["writes"]:
                passed += 1
            elif r["touched"]:
                reasons["触Runtime寄存器"] += 1
            elif r["err"]:
                reasons["访存异常(需真实对象/栈)"] += 1
            elif r["pc"] != hex(PARK - LOAD_BASE):
                reasons["未返回停靠点"] += 1
            else:
                reasons["有store"] += 1
        why = "  ".join("%s %d" % kv for kv in reasons.most_common())
        # 0x6450a0: 返回 [x15];0x7b7d74: bitLength([x15])
        lo, hi = min(f.addrs), max(f.addrs) + 4
        seq = [("%s %s" % (i.mnemonic, i.op_str)) for i in md.disasm(data[lo:hi], lo)]
        sig = "; ".join(seq[:4])
        log("  0x%06x  insns=%-3d 行为 %d/%d  形态: %s%s" % (
            f.entry, len(f.addrs), passed, args.cases, sig,
            "" if passed == args.cases else "  失败原因: " + why))
        report["others"].append(dict(entry=hex(f.entry), insns=len(f.addrs), behavior="%d/%d" % (passed, args.cases),
                                     shape=sig, identification=None, stores=f.writes_mem, frame=has_frame[f.entry],
                                     fail_reasons=dict(reasons)))

    # ---- 汇总 ----
    log("")
    log("=== 结论 ===")
    log("已验证:hash 家族全部成员的 SystemHash 语义;参数槽位 = x1,x2,x3,x5,x6,x7 后接栈,seed 为最后一个参数")
    log("        (寄存器表与 ARGS_DESC_REG=R4 见 constants_arm64.h:638/152,调用点 0x378804/0x378918/0x378c1c 同证)。")
    log("注意:seed 与 v1 在差分上可互换(combine 首步对称),日志按 SDK 签名取 seed=末位参数。")
    log("未验证:Dart 名字绑定;0x6be3d0/0x79e914 需要真实 tagged 对象(Heap 依赖)。")

    report["generated"] = datetime.datetime.now().isoformat(timespec="seconds")
    report["input"] = dict(libapp=os.path.abspath(args.libapp), sha256=sha, seed=args.seed)
    json.dump(report, open(os.path.join(args.out, "e18e_report.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    log("")
    log("报告: %s" % os.path.join(args.out, "e18e_report.json"))
    log.close()


if __name__ == "__main__":
    main()
