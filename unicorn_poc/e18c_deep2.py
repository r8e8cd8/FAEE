#!/usr/bin/env python3
"""E18c —— 深测第二轮:P2 失败诊断 + 合法对象布局重试 + 严格差分识别。

上一轮(e18b)发现:
  P1 9/9 全过,但差分识别只命中 hash2 —— 因为没考虑"seed 在哪个寄存器"和"哪些寄存器只写不读"。
  P2 大面积 FAIL,原因未细分(可能是垃圾数据导致循环超步、越界读、或真写内存)。

本轮修正:
  1. 对每个候选用 capstone regs_access 提取"只读寄存器集合",输入向量按读集构造。
  2. 差分识别穷举 seed 位置(把哪个寄存器当 seed),全部组合与 SystemHash.hashN 对照。
  3. P2 失败原因逐条归类:UNMAPPED 读/写地址、超步数(count 用尽)、Runtime 寄存器被改、写了内存。
  4. P2 重试:scratch 页填充合法 Smi 对象布局(偶数字 = Smi 标签 0 = 值 1),
     模拟"全 Smi 字段的堆对象",验证是否只是数据问题。
用法:
    py -3.12 unicorn_poc/e18c_deep2.py analysis/billd/lib/arm64-v8a/libapp.so --out unicorn_poc/e18c_out
"""
from __future__ import annotations
import argparse
import collections
import datetime
import hashlib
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
SENTINEL = 0x5E171A0BCAFEF00D
RT_REGS = [AC.UC_ARM64_REG_X21, AC.UC_ARM64_REG_X22, AC.UC_ARM64_REG_X24,
           AC.UC_ARM64_REG_X26, AC.UC_ARM64_REG_X27, AC.UC_ARM64_REG_X28]
RT_NAMES = ["x21", "x22", "x24", "x26", "x27", "x28"]
M = 0xFFFFFFFF
M1, M2, M3, M4 = 0x1FFFFFFF, 0x0007FFFF, 0x03FFFFFF, 0x00003FFF

REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 16)}


def combine(h, v):
    h = M1 & (h + (v & M))
    h = M1 & (h + ((M2 & h) << 10))
    return h ^ (h >> 6)


def finish(h):
    h = M1 & (h + ((M3 & h) << 3))
    h = h ^ (h >> 11)
    return M1 & (h + ((M4 & h) << 15))


def make_hash_n(n):
    def f(*args):
        h = args[-1]  # (v1..vn, seed) 的最后一个是 seed
        for v in args[:n]:
            h = combine(h, v)
        return finish(h)
    return f


REFS = {n: make_hash_n(n) for n in range(1, 7)}


class Exec:
    def __init__(self, uc):
        self.uc = uc
        self.reads, self.writes = [], []
        uc.hook_add(UC_HOOK_MEM_READ, lambda uc, a, addr, s, v, u: self.reads.append((addr, s)))
        uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, a, addr, s, v, u: self.writes.append((addr, s, v)))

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
        err, err_detail = None, None
        try:
            uc.emu_start(LOAD_BASE + entry_va, PARK, count=max_count)
        except UcError as e:
            err = str(e)
            err_detail = hex(e.errno_addr) if hasattr(e, "errno_addr") else None
        x0 = uc.reg_read(AC.UC_ARM64_REG_X0)
        pc = uc.reg_read(AC.UC_ARM64_REG_PC)
        after = [uc.reg_read(r) for r in RT_REGS]
        touched = [n for n, b, a in zip(RT_NAMES, before, after) if b != a]
        return dict(x0=x0, pc=hex(pc - LOAD_BASE), err=err, err_addr=err_detail,
                    touched=touched, reads=self.reads.copy(), writes=self.writes.copy(),
                    ok=err is None and pc == PARK and not touched)


def read_regs_of(ins, f):
    """函数体里'被读过'的 x 寄存器(排除写)。"""
    reads = set()
    for a in f.addrs:
        try:
            rd, wr = ins[a].regs_access()
        except Exception:
            continue
        for r in rd:
            n = ins[a].reg_name(r)
            if n in REG:
                reads.add(n)
    return sorted(reads, key=lambda s: int(s[1:]))


def main():
    ap = argparse.ArgumentParser(description="E18c 深测第二轮")
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/e18c_out")
    ap.add_argument("--cases", type=int, default=24)
    ap.add_argument("--seed", type=int, default=1234)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e18c_deep2.log"))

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

    log("E18c —— 深测第二轮(读集提取 / seed 穷举差分 / P2 诊断与 Smi 布局重试)")
    log("时间: %s" % datetime.datetime.now().isoformat(timespec="seconds"))
    log("输入: %s (sha256 %s)" % (os.path.abspath(args.libapp), sha))
    log("")

    report = dict(identifications={}, pure_rows=[], readonly_rows=[], readonly_diag={})

    # ---------- P1v2:严格差分识别 ----------
    log("=== P1v2 纯寄存器叶子:按读集构造输入,穷举 seed 位置 ===")
    for fi, f in enumerate(pure):
        rr = read_regs_of(ins, f)
        log("  [%d] 0x%06x insns=%d 读寄存器=%s" % (fi + 1, f.entry, len(f.addrs), rr))
        ident = None
        # 候选语义:hashN,N = len(rr)-1(seed 占一个读寄存器)
        n = len(rr) - 1
        if 1 <= n <= 6:
            # 输入:对每个可能的 seed 位置 s,值按读寄存器顺序填(除 seed 槽)
            for seed_idx in range(len(rr)):
                ok = True
                for _ in range(6):
                    vals = [rng.randrange(0, 1 << 32) for _ in rr]
                    reg_vals = dict(zip(rr, vals))
                    r = ex.run(f.entry, reg_vals)
                    expect = REFS[n](*(vals[:seed_idx] + vals[seed_idx + 1:]))  # seed=vals[seed_idx]
                    if not r["ok"] or r["writes"] or r["x0"] != expect:
                        ok = False
                        break
                if ok:
                    ident = "SystemHash.hash%d(seed=%s, 值=%s)" % (
                        n, rr[seed_idx], ",".join(rr[:seed_idx] + rr[seed_idx + 1:]))
                    break
        verdict = ident or "semantic-unknown(行为通过,语义未识别)"
        log("        -> %s" % verdict)
        report["pure_rows"].append(dict(entry=hex(f.entry), insns=len(f.addrs), read_regs=rr,
                                        identification=ident))
        if ident:
            report["identifications"][hex(f.entry)] = ident

    # ---------- P2v2:诊断 + Smi 布局重试 ----------
    log("")
    log("=== P2v2 只读内存叶子:失败原因诊断 + 合法 Smi 对象布局重试 ===")
    # 两种布局:随机字节(上轮) vs 全 Smi 字段(偶数字 0x2 = Smi 1)
    def fill_smi():
        b = bytearray(SCRATCH_SIZE)
        for off in range(0, SCRATCH_SIZE, 8):
            b[off:off + 8] = (2).to_bytes(8, "little")  # Smi 1
        return bytes(b)

    layouts = {"random": bytes(rng.randrange(0, 256) for _ in range(SCRATCH_SIZE)), "smi": fill_smi()}
    for fi, f in enumerate(romem):
        rows = {}
        for lname, blob in layouts.items():
            uc.mem_write(SCRATCH, blob)
            res = []
            for _c in range(min(args.cases, 8)):
                inp = [SCRATCH + rng.randrange(0, SCRATCH_SIZE - 0x100) + 1 for _ in range(3)]
                r = ex.run(f.entry, dict(zip(("x1", "x2", "x3"), inp)), max_count=400000)
                res.append(r)
            # 归类
            kinds = collections.Counter()
            for r in res:
                if r["ok"]:
                    kinds["pass"] += 1
                elif r["err"] and "UNMAPPED" in (r["err"] or "") and r["reads"]:
                    kinds["err:读越界(非scratch)"] += 1
                elif r["err"]:
                    kinds["err:%s" % r["err"].split("(")[0]] += 1
                elif r["pc"] != hex(PARK - LOAD_BASE):
                    kinds["超步数(循环未终止)"] += 1
                elif r["touched"]:
                    kinds["Runtime寄存器被改:%s" % ",".join(r["touched"])] += 1
                elif r["writes"]:
                    kinds["写了内存"] += 1
            rows[lname] = dict(kinds=dict(kinds), n=len(res),
                               reads_outside=sum(1 for r in res for a, _ in r["reads"]
                                                 if not (SCRATCH <= a < SCRATCH + SCRATCH_SIZE)))
        best = max(rows, key=lambda k: rows[k]["kinds"].get("pass", 0))
        log("  [%2d] 0x%06x insns=%-4d mem_ops=%-3d  随机:%s  Smi:%s  reads越界=%d" % (
            fi + 1, f.entry, len(f.addrs), f.mem,
            dict(rows["random"]["kinds"]), dict(rows["smi"]["kinds"]), rows[best]["reads_outside"]))
        report["readonly_rows"].append(dict(entry=hex(f.entry), insns=len(f.addrs), mem_ops=f.mem,
                                            layouts={k: v["kinds"] for k, v in rows.items()}))
        report["readonly_diag"][hex(f.entry)] = rows

    # ---------- 汇总 ----------
    log("")
    log("=== 汇总 ===")
    for e, nm in sorted(report["identifications"].items()):
        log("  识别 %s -> %s" % (e, nm))
    log("")
    log("说明:识别使用差分对照(6 组随机输入,含 seed 位置穷举),不依赖常数猜测;")
    log("      未识别的函数如实标注 semantic-unknown,不宣称语义。")

    report["generated"] = datetime.datetime.now().isoformat(timespec="seconds")
    report["input"] = dict(libapp=os.path.abspath(args.libapp), sha256=sha, seed=args.seed)
    json.dump(report, open(os.path.join(args.out, "e18c_report.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    log("")
    log("报告: %s" % os.path.join(args.out, "e18c_report.json"))
    log.close()


if __name__ == "__main__":
    main()
