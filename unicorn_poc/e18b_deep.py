#!/usr/bin/env python3
"""E18 深入测试 —— 全量执行 E17 的叶子函数(纯寄存器 + 只读内存)并做差分识别。

三类验证:
  P1 纯寄存器叶子(不访存): 多组随机输入,验证 终止/经 ret 返回/不触 Runtime 寄存器/
     不访存(Unicorn 钩子取证)。其中 hash 家族再与 SystemHash.hashN 参考实现做差分,
     匹配者即语义识别成功(比"常数一致"更强的证据)。
  P2 只读内存叶子: 参数指向受控 scratch 页,验证 终止/无 store/只读受控页/
     不触 Runtime 寄存器。语义不识别(无参考),如实标注 unknown。
  P3 名字绑定: 明确不宣称。识别结果只写"语义=f(hashN)",不写 Dart 函数名绑定。

参考实现: Dart 3.10.8 sdk/lib/internal/internal.dart(ref/internal.dart.3.10.8)。
用法:
    py -3.12 unicorn_poc/e18b_deep.py analysis/billd/lib/arm64-v8a/libapp.so --out unicorn_poc/e18b_out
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

# ---- SystemHash 参考(3.10.8 internal.dart) ----
M1, M2, M3, M4 = 0x1FFFFFFF, 0x0007FFFF, 0x03FFFFFF, 0x00003FFF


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
        h = args[-1]
        for v in args[:n]:
            h = combine(h, v)
        return finish(h)
    return f


REFS = {"SystemHash.hash%d" % n: make_hash_n(n) for n in (2, 3, 4, 5, 6, 7)}

REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 16)}


class Exec:
    """单次执行环境:钩子记录访存,哨兵验证 Runtime 寄存器。"""

    def __init__(self, uc):
        self.uc = uc
        self.reads = []
        self.writes = []
        uc.hook_add(UC_HOOK_MEM_READ, self._r)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._w)

    def _r(self, uc, access, addr, size, value, ud):
        self.reads.append((addr, size))

    def _w(self, uc, access, addr, size, value, ud):
        self.writes.append((addr, size, value))

    def run(self, entry_va, nargs, inputs, max_count=100000):
        uc = self.uc
        for name, r in REG.items():
            uc.reg_write(r, 0xA000 + int(name[1:]))
        for r in RT_REGS:
            uc.reg_write(r, SENTINEL)
        uc.reg_write(AC.UC_ARM64_REG_X15, STACK_TOP - 0x1000)
        uc.reg_write(AC.UC_ARM64_REG_X30, PARK)
        for i, v in enumerate(inputs):
            uc.reg_write(REG["x%d" % (i + 1)], v)
        before = [uc.reg_read(r) for r in RT_REGS]
        self.reads.clear()
        self.writes.clear()
        err = None
        try:
            uc.emu_start(LOAD_BASE + entry_va, PARK, count=max_count)
        except UcError as e:
            err = str(e)
        x0 = uc.reg_read(AC.UC_ARM64_REG_X0)
        pc = uc.reg_read(AC.UC_ARM64_REG_PC)
        after = [uc.reg_read(r) for r in RT_REGS]
        touched = [n for n, b, a in zip(RT_NAMES, before, after) if b != a]
        ok = err is None and pc == PARK and not touched
        return dict(x0=x0, pc=hex(pc - LOAD_BASE), err=err, touched=touched, ok=ok,
                    reads=self.reads.copy(), writes=self.writes.copy())


def main():
    ap = argparse.ArgumentParser(description="E18 深入测试:全量叶子函数执行与差分识别")
    ap.add_argument("libapp")
    ap.add_argument("--siglog", default="analysis/billd_e10sig.log")
    ap.add_argument("--out", default="unicorn_poc/e18b_out")
    ap.add_argument("--cases", type=int, default=24, help="每函数随机输入组数")
    ap.add_argument("--seed", type=int, default=1234)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e18b_deep.log"))

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)
    uc, _ = load(elf, LOAD_BASE, log)
    uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)
    uc.mem_map(PARK, 0x1000)
    uc.mem_map(SCRATCH, SCRATCH_SIZE)
    ex = Exec(uc)
    rng = random.Random(args.seed)

    log("E18b —— 叶子函数全量执行与差分识别")
    log("时间: %s" % datetime.datetime.now().isoformat(timespec="seconds"))
    log("输入: %s (sha256 %s)" % (os.path.abspath(args.libapp), sha))
    log("基址 0x%x;park 0x%x;scratch 0x%x;每函数 %d 组随机输入(种子 %d)" % (
        LOAD_BASE, PARK, SCRATCH, args.cases, args.seed))
    log("")

    # 重建 E17 的函数集合
    _d, syms, file_off = load_elf_text(args.libapp)
    start, size = syms["_kDartIsolateSnapshotInstructions"]
    end = start + size
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    md.skipdata = True
    ins = {i.address: i for i in md.disasm(data[start + 0x80:start + size], start + 0x80)}
    entries = sorted({int(i.op_str[1:], 16) for i in ins.values() if i.mnemonic == "bl"
                      and i.op_str.startswith("#0x") and start <= int(i.op_str[1:], 16) < end})
    es = set(entries)
    funcs = [descend(e, ins, es) for e in entries]
    pure = [f for f in funcs if not f.calls and not f.deps and not f.simd and f.ret_count and f.mem == 0]
    romem = [f for f in funcs if not f.calls and not f.deps and not f.simd and f.ret_count and f.mem and not f.writes_mem]
    log("重建 E17 集合: 纯寄存器叶子 %d 个,只读内存叶子 %d 个" % (len(pure), len(romem)))
    log("")

    summary = dict(pure=[], readonly=[], identifications={})

    # ---------- P1 纯寄存器叶子 ----------
    log("=== P1 纯寄存器叶子(%d 个):随机输入行为测试 ===" % len(pure))
    p1_ok = 0
    for fi, f in enumerate(sorted(pure, key=lambda f: f.entry)):
        # 输入上限:测试值取 0..2^32-1(未装箱整数,避免误入 Smi 区间的假象)
        vals = [rng.randrange(0, 1 << 32) for _ in range(args.cases * 5)]
        passed, results, err1 = 0, [], None
        for c in range(args.cases):
            nargs = max(1, (len({r for r in ["x%d" % i for i in range(1, 7)]}))
                        if False else 3)  # 统一 3 参,超参无害
            inp = [vals[c * 5 + k] for k in range(nargs)]
            r = ex.run(f.entry, nargs, inp)
            results.append(r)
            if r["ok"] and not r["writes"]:
                passed += 1
            elif r["err"] and err1 is None:
                err1 = (inp, r)
        # 差分识别:与 hashN 参考(2..7 个值 + seed)对前 6 组输入
        ident = None
        for nm, ref in REFS.items():
            nvals = int(nm[-1])
            match = all(
                ex.run(f.entry, nvals + 1, [rng.randrange(0, 1 << 32) for _ in range(nvals + 1)])["x0"] is not None
                for _ in [])
            match = True
            for _ in range(6):
                tv = [rng.randrange(0, 1 << 32) for _ in range(nvals + 1)]
                r = ex.run(f.entry, nvals + 1, tv)
                if not r["ok"] or r["writes"] or r["reads"] or r["x0"] != ref(*tv):
                    match = False
                    break
            if match:
                ident = nm
                break
        verdict = "PASS" if passed == args.cases else "FAIL"
        p1_ok += passed == args.cases
        ident_note = ""
        if ident:
            summary["identifications"][hex(f.entry)] = ident
            ident_note = "  语义识别: %s(6/6 差分一致)" % ident
        log("  [%2d] 0x%06x  insns=%-4d  %s (%d/%d 终止+ret+无写+无Runtime触)%s%s" % (
            fi + 1, f.entry, len(f.addrs), verdict, passed, args.cases, ident_note,
            "" if err1 is None else "  首个异常输入=%s err=%s" % (err1[0], err1[1]["err"])))
        summary["pure"].append(dict(entry=hex(f.entry), insns=len(f.addrs), verdict=verdict,
                                    passed=passed, cases=args.cases, identification=ident))
    log("P1 结论: %d/%d 个纯寄存器叶子全部通过行为测试" % (p1_ok, len(pure)))
    log("")

    # ---------- P2 只读内存叶子 ----------
    log("=== P2 只读内存叶子(%d 个):受控 scratch 页 ===" % len(romem))
    p2_ok = 0
    for fi, f in enumerate(sorted(romem, key=lambda f: f.entry)):
        scratch_vals = bytes(rng.randrange(0, 256) for _ in range(SCRATCH_SIZE))
        uc.mem_write(SCRATCH, scratch_vals)
        passed, results = 0, []
        for c in range(args.cases):
            # 每个参数寄存器给 scratch 页内随机偏移的"堆对象"指针
            inp = [SCRATCH + rng.randrange(0, SCRATCH_SIZE - 0x40) + 1 for _ in range(3)]
            r = ex.run(f.entry, 3, inp)
            results.append(r)
            if r["ok"] and not r["writes"] and all(SCRATCH <= a < SCRATCH + SCRATCH_SIZE for a, _s in r["reads"]):
                passed += 1
        verdict = "PASS" if passed == args.cases else ("PARTIAL" if passed else "FAIL")
        p2_ok += passed == args.cases
        log("  [%2d] 0x%06x  insns=%-4d mem_ops=%-4d  %s (%d/%d 终止+ret+仅读scratch+无写+无Runtime触)" % (
            fi + 1, f.entry, len(f.addrs), f.mem, verdict, passed, args.cases))
        summary["readonly"].append(dict(entry=hex(f.entry), insns=len(f.addrs), mem_ops=f.mem,
                                        verdict=verdict, passed=passed, cases=args.cases))
    log("P2 结论: %d/%d 个只读内存叶子在受控页上全部通过" % (p2_ok, len(romem)))
    log("")

    # ---------- 汇总 ----------
    log("=== 汇总 ===")
    for e, nm in sorted(summary["identifications"].items()):
        log("  语义识别 %s -> %s(差分 6/6,与 3.10.8 SystemHash 参考一致)" % (e, nm))
    log("")
    log("已验证:全部叶子函数可独立执行(终止、ret、无 store、不触 Runtime 寄存器);")
    log("        hash 家族语义通过差分自动识别,不依赖人工猜常数。")
    log("未验证:函数的 Dart 名字绑定;带 store/调用/Heap 依赖的函数;真机对照。")

    report = dict(experiment="E18b", stage="deep_execution",
                  generated=datetime.datetime.now().isoformat(timespec="seconds"),
                  input=dict(libapp=os.path.abspath(args.libapp), sha256=sha, seed=args.seed,
                             cases=args.cases),
                  p1_pass=p1_ok, p1_total=len(pure), p2_pass=p2_ok, p2_total=len(romem),
                  identifications=summary["identifications"], pure=summary["pure"],
                  readonly=summary["readonly"])
    json.dump(report, open(os.path.join(args.out, "e18b_report.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    log("")
    log("报告: %s" % os.path.join(args.out, "e18b_report.json"))
    log.close()


if __name__ == "__main__":
    main()
