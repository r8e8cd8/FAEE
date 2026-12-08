#!/usr/bin/env python3
"""E18d —— 深测第三轮:修正差分识别 + 越界读取证。

修正点(e18c 的两处问题):
  1. 差分期望值计算错误:seed 被丢弃。本轮直接按 combine 链计算:
     h=seed; 对值寄存器的某个排列依次 combine; finish。
     穷举 = seed 位置 × 值排列(先试寄存器序,失败再全排列)。
  2. 越界读取证:记录 scratch 之外的实际读地址(判断落在栈/代码段/池)。
  3. err 函数(0x6be3d0/0x79e914):指针改放页中部,避开负偏移掉进未映射间隙。
用法:
    py -3.12 unicorn_poc/e18d_deep3.py analysis/billd/lib/arm64-v8a/libapp.so --out unicorn_poc/e18d_out
"""
from __future__ import annotations
import argparse
import collections
import datetime
import hashlib
import itertools
import json
import os
import random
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
PARK = 0x20000000
SCRATCH = 0x21000000
SCRATCH_SIZE = 0x10000
SCRATCH_MID = SCRATCH + SCRATCH_SIZE // 2
SENTINEL = 0x5E171A0BCAFEF00D
RT_REGS = [AC.UC_ARM64_REG_X21, AC.UC_ARM64_REG_X22, AC.UC_ARM64_REG_X24,
           AC.UC_ARM64_REG_X26, AC.UC_ARM64_REG_X27, AC.UC_ARM64_REG_X28]
RT_NAMES = ["x21", "x22", "x24", "x26", "x27", "x28"]
M = 0xFFFFFFFF
M1, M2, M3, M4 = 0x1FFFFFFF, 0x0007FFFF, 0x03FFFFFF, 0x00003FFF
REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 16)}


def sys_combine(h, v):
    h = M1 & (h + (v & M))
    h = M1 & (h + ((M2 & h) << 10))
    return h ^ (h >> 6)


def sys_finish(h):
    h = M1 & (h + ((M3 & h) << 3))
    h = h ^ (h >> 11)
    return M1 & (h + ((M4 & h) << 15))


def sys_hash(seed, values):
    h = seed
    for v in values:
        h = sys_combine(h, v)
    return sys_finish(h)


class Exec:
    def __init__(self, uc):
        self.uc = uc
        self.reads, self.writes = [], []
        uc.hook_add(UC_HOOK_MEM_READ, lambda uc, a, addr, s, v, u: self.reads.append(addr))
        uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, a, addr, s, v, u: self.writes.append(addr))

    def run(self, entry_va, reg_vals, max_count=200000):
        uc = self.uc
        for name, r in REG.items():
            uc.reg_write(r, 0xA000 + int(name[1:]))
        for r in RT_REGS:
            uc.reg_write(r, SENTINEL)
        uc.reg_write(AC.UC_ARM64_REG_X15, STACK_TOP - 0x1000)
        uc.reg_write(AC.UC_ARM64_REG_X30, PARK)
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
        out = dict(x0=uc.reg_read(AC.UC_ARM64_REG_X0), pc=hex(uc.reg_read(AC.UC_ARM64_REG_PC) - LOAD_BASE),
                   err=err, touched=[n for n, b, a in zip(RT_NAMES, before,
                                  [uc.reg_read(r) for r in RT_REGS]) if b != a],
                   reads=self.reads.copy(), writes=self.writes.copy())
        out["ok"] = err is None and out["pc"] == hex(PARK - LOAD_BASE) and not out["touched"]
        return out


def read_regs_of(ins, f):
    reads = set()
    for a in f.addrs:
        try:
            rd, _wr = ins[a].regs_access()
        except Exception:
            continue
        for r in rd:
            n = ins[a].reg_name(r)
            if n in REG:
                reads.add(n)
    return sorted(reads, key=lambda s: int(s[1:]))


def identify(uc_ex, f, rr, rng, probe_cases=5):
    """穷举 seed 位置 × 值排列,与 SystemHash 语义差分。返回 (描述, 匹配) 或 None。"""
    n = len(rr) - 1
    if not (1 <= n <= 6):
        return None
    test_vecs = [[rng.randrange(0, 1 << 32) for _ in rr] for _ in range(probe_cases)]

    def try_map(seed_idx, order):
        for vals in test_vecs:
            reg_vals = {r: vals[i] for i, r in enumerate(rr)}
            r = uc_ex.run(f.entry, reg_vals)
            if not r["ok"] or r["writes"]:
                return False
            expect = sys_hash(vals[seed_idx], [vals[i] for i in order])
            if r["x0"] != expect:
                return False
        return True

    for seed_idx in range(len(rr)):
        others = [i for i in range(len(rr)) if i != seed_idx]
        # 1) 寄存器序
        if try_map(seed_idx, others):
            return "SystemHash.hash%d(seed=%s, 值序=%s)" % (
                n, rr[seed_idx], ",".join(rr[i] for i in others))
        # 2) 全排列
        for perm in itertools.permutations(others):
            if list(perm) == others:
                continue
            if try_map(seed_idx, list(perm)):
                return "SystemHash.hash%d(seed=%s, 值序=%s)" % (
                    n, rr[seed_idx], ",".join(rr[i] for i in perm))
    return None


def main():
    ap = argparse.ArgumentParser(description="E18d 深测第三轮")
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/e18d_out")
    ap.add_argument("--cases", type=int, default=24)
    ap.add_argument("--seed", type=int, default=1234)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e18d_deep3.log"))

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)
    uc, _ = load(elf, LOAD_BASE, log)
    uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)
    uc.mem_map(PARK, 0x1000)
    uc.mem_map(SCRATCH, SCRATCH_SIZE)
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
    pure = sorted((f for f in funcs if not f.calls and not f.deps and not f.simd
                   and f.ret_count and f.mem == 0), key=lambda f: f.entry)
    romem = sorted((f for f in funcs if not f.calls and not f.deps and not f.simd
                    and f.ret_count and f.mem and not f.writes_mem), key=lambda f: f.entry)

    log("E18d —— 深测第三轮(差分修正 + 越界读取证)")
    log("时间: %s" % datetime.datetime.now().isoformat(timespec="seconds"))
    log("输入: %s (sha256 %s)" % (os.path.abspath(args.libapp), sha))
    log("")

    report = dict(identifications={}, readonly=[])

    # ---- P1: 严格差分识别 ----
    log("=== P1 差分识别(seed 位置 × 值排列穷举,5 组探针) ===")
    for f in pure:
        rr = read_regs_of(ins, f)
        r = identify(ex, f, rr, rng)
        if r:
            # 识别成功后再跑完整行为测试
            n = len(rr)
            passed = 0
            for _ in range(args.cases):
                vals = [rng.randrange(0, 1 << 32) for _ in rr]
                res = ex.run(f.entry, dict(zip(rr, vals)))
                if res["ok"] and not res["writes"]:
                    passed += 1
            log("  0x%06x  %s   行为 %d/%d" % (f.entry, r, passed, args.cases))
            report["identifications"][hex(f.entry)] = dict(semantic=r, behavior="%d/%d" % (passed, args.cases))
        else:
            # 行为测试照跑
            passed = 0
            for _ in range(args.cases):
                vals = [rng.randrange(0, 1 << 32) for _ in rr] or [rng.randrange(0, 1 << 32)]
                res = ex.run(f.entry, dict(zip(rr, vals)))
                if res["ok"] and not res["writes"]:
                    passed += 1
            log("  0x%06x  semantic-unknown(读寄存器=%s)   行为 %d/%d" % (
                f.entry, rr or "-", passed, args.cases))
            report["identifications"][hex(f.entry)] = dict(semantic=None,
                                                           read_regs=rr, behavior="%d/%d" % (passed, args.cases))

    # ---- P2: 越界读取证 ----
    log("")
    log("=== P2 越界读取证(指针放页中部 0x%x,记录 scratch 外的读地址分布) ===" % SCRATCH_MID)
    for f in romem:
        uc.mem_write(SCRATCH, bytes(rng.randrange(0, 256) for _ in range(SCRATCH_SIZE)))
        passed = 0
        outside = collections.Counter()
        kinds = collections.Counter()
        for _c in range(args.cases):
            inp = {("x%d" % (i + 1)): SCRATCH_MID + rng.randrange(-0x40, 0x40) + 1 for i in range(3)}
            r = ex.run(f.entry, inp, max_count=400000)
            if r["ok"]:
                passed += 1
            elif r["err"]:
                kinds["err:%s" % r["err"].split("(")[0]] += 1
            elif r["pc"] != hex(PARK - LOAD_BASE):
                kinds["超步数"] += 1
            elif r["touched"]:
                kinds["Runtime触:%s" % ",".join(r["touched"])] += 1
            for a in r["reads"]:
                if not (SCRATCH <= a < SCRATCH + SCRATCH_SIZE):
                    outside["%s+0x%x" % ("stack" if STACK_TOP - STACK_SIZE <= a < STACK_TOP else "other",
                                         a - (STACK_TOP - STACK_SIZE) if STACK_TOP - STACK_SIZE <= a < STACK_TOP else a)] += 1
        log("  0x%06x insns=%-4d mem=%-3d  pass %d/%d  %s  越界读样本: %s" % (
            f.entry, len(f.addrs), f.mem, passed, args.cases, dict(kinds) or "-",
            dict(list(outside.most_common(3)))))
        report["readonly"].append(dict(entry=hex(f.entry), insns=len(f.addrs), mem=f.mem,
                                       passed=passed, cases=args.cases, kinds=dict(kinds),
                                       outside_sample=dict(list(outside.most_common(5)))))

    log("")
    for e, v in sorted(report["identifications"].items()):
        if v.get("semantic"):
            log("识别 %s -> %s" % (e, v["semantic"]))
    log("")
    report["generated"] = datetime.datetime.now().isoformat(timespec="seconds")
    report["input"] = dict(libapp=os.path.abspath(args.libapp), sha256=sha, seed=args.seed)
    json.dump(report, open(os.path.join(args.out, "e18d_report.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    log("报告: %s" % os.path.join(args.out, "e18d_report.json"))
    log.close()


if __name__ == "__main__":
    main()
