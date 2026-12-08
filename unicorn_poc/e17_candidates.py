#!/usr/bin/env python3
"""E17 —— 候选 Dart AOT 函数静态筛选(BilldDesk, Dart 3.10.8, arm64)。

BilldDesk 现有真机资料(billd_e10sig.log)只有函数名和签名,没有入口地址,且 AOT 函数入口
没有对齐填充。因此这里完全离线做两件事:

  Tier A: 从 e10sig 日志解析带名字的候选(签名已知,入口未知)。
  Tier B: 以所有 `bl` 直接调用目标为入口,递归下降切出函数体,按机器码标注依赖,
          找出"无调用、无 Runtime 寄存器依赖"的叶子函数(入口/范围已知,名字未知)。

只做静态分析,不执行任何指令,不伪造名字与入口的对应关系。

寄存器约定来自 Dart 3.10.8 runtime/vm/constants_arm64.h(见 unicorn_poc/ref/)。
用法:
    py -3.12 unicorn_poc/e17_candidates.py analysis/billd/lib/arm64-v8a/libapp.so \
        --siglog analysis/billd_e10sig.log --out unicorn_poc/e17_out
"""
from __future__ import annotations
import argparse
import collections
import datetime
import hashlib
import json
import os
import re
import struct
import sys

import capstone

LOAD_BASE_NOTE = "所有地址均为 ELF 内虚拟地址(p_vaddr);Unicorn 中 = 加载基址 + vaddr"

# Dart 3.10.8 arm64 寄存器约定(constants_arm64.h)
DART_REGS = {
    "x15": "SP", "x29": "FP", "x16": "TMP", "x17": "TMP2", "x27": "PP(ObjectPool)",
    "x21": "DISPATCH_TABLE_REG", "x24": "CODE_REG", "x26": "THR(Thread)", "x28": "HEAP_BITS",
    "x22": "NULL_REG", "x30": "LR",
}
# 依赖 Runtime 状态的寄存器:用到任意一个 => 函数不是"纯计算"
RUNTIME_REGS = {"x26": "THR", "x27": "PP", "x22": "NULL_REG", "x28": "HEAP_BITS",
                "x21": "DISPATCH_TABLE", "x24": "CODE_REG"}
# 参数寄存器:按 kDartAvailableCpuRegs 中未保留的寄存器从低到高(推断,未在真机验证)
ARG_REGS = ["x%d" % i for i in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14)]

TERMINATORS = ("ret", "retaa", "retab", "br", "braa", "brab", "blr", "blraa", "blrab",
               "eret", "drps")
MAX_FUNC_BYTES = 0x2000


def load_elf_text(path):
    data = open(path, "rb").read()
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    loads, dyn_off = [], None
    for i in range(e_phnum):
        p_type, _f, p_offset, p_vaddr, _pa, filesz, _m, _a = struct.unpack_from("<IIQQQQQQ", data, e_phoff + 56 * i)
        if p_type == 1:
            loads.append((p_offset, p_vaddr, filesz))
        if p_type == 2:
            dyn_off = p_offset
    # 动态符号:符号数取 DT_HASH 的 nchain
    syms, strtab, symtab, nchain = {}, None, None, None
    off = dyn_off
    while True:
        tag, val = struct.unpack_from("<qQ", data, off)
        if tag == 5:
            strtab = val
        if tag == 6:
            symtab = val
        if tag == 4:
            nchain = struct.unpack_from("<I", data, val + 4)[0]
        if tag == 0:
            break
        off += 16
    for k in range(nchain):
        st_name, _i, _o, shndx, value, size = struct.unpack_from("<IBBHQQ", data, symtab + 24 * k)
        if shndx:
            end = data.index(b"\0", strtab + st_name)
            syms[data[strtab + st_name:end].decode()] = (value, size)

    def file_off(vaddr):
        for o, v, sz in loads:
            if v <= vaddr < v + sz:
                return o + (vaddr - v)
        raise ValueError("vaddr 0x%x 不在任何 LOAD 段" % vaddr)

    return data, syms, file_off


def parse_siglog(path):
    """解析 [E10.1] 行:name tparam impl fixed opt named VALUE ntype ptcid prag lib。"""
    rows = []
    pat = re.compile(r"^\[E10\.1\]\s+(\S.*?)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s*$")
    for line in open(path, encoding="utf-8", errors="replace"):
        if not line.startswith("[E10.1]   ") or "@ lib" in line or line.startswith("[E10.1]   name"):
            continue
        m = pat.match(line.rstrip("\n"))
        if not m:
            continue
        name = m.group(1).strip()
        rows.append(dict(name=name, type_params=int(m.group(2)), implicit=int(m.group(3)),
                         fixed=int(m.group(4)), optional=int(m.group(5)), named=int(m.group(6)),
                         value_params=int(m.group(7)), n_param_types=int(m.group(8)),
                         ptcid=int(m.group(9)), lib=m.group(11)))
    return rows


class Func:
    __slots__ = ("entry", "addrs", "deps", "calls", "ret_count", "fallthrough_end", "mem", "writes_mem", "simd")

    def __init__(self, entry):
        self.entry = entry
        self.addrs = set()
        self.deps = set()
        self.calls = []
        self.ret_count = 0
        self.fallthrough_end = None
        self.mem = 0
        self.writes_mem = 0
        self.simd = False


def descend(entry, ins, is_entry):
    """从入口递归下降。ins: addr -> cs insn;is_entry: addr 是否为 bl 目标。"""
    f = Func(entry)
    stack = [entry]
    seen_branch_out = False
    while stack:
        a = stack.pop()
        while True:
            if a in f.addrs or a not in ins or len(f.addrs) > MAX_FUNC_BYTES // 4:
                break
            i = ins[a]
            f.addrs.add(a)
            try:
                read, write = i.regs_access()
            except Exception:
                read, write = [], []
            for r in set(read) | set(write):
                n = i.reg_name(r)
                if n in RUNTIME_REGS:
                    f.deps.add(n)
            for op in i.operands:
                if op.type == capstone.arm64.ARM64_OP_MEM:
                    f.mem += 1
                    if i.mnemonic.startswith(("st", "cas", "swp", "ldaxr", "ldxr")) and not i.mnemonic.startswith("ld"):
                        f.writes_mem += 1
                if op.type == capstone.arm64.ARM64_OP_REG:
                    rn = i.reg_name(op.reg) or ""
                    if rn[:1] in "vsdqbh" and rn not in ("b", "h"):
                        f.simd = True
            m = i.mnemonic
            if m == "bl":
                f.calls.append((a, int(i.op_str[1:], 16), "bl"))
                a += 4
                continue
            if m == "blr":
                f.calls.append((a, i.op_str, "blr"))
                break
            if m == "br" or m.startswith("bra"):
                break
            if m.startswith("ret"):
                f.ret_count += 1
                break
            if m in ("brk", "hlt", "svc", "hvc", "smc", "udf") or m.startswith("dc ") or m == "z":
                break
            if m == "b":
                t = int(i.op_str[1:], 16)
                if t in is_entry:
                    f.calls.append((a, t, "b-tailcall"))
                else:
                    stack.append(t)  # 等价于继续,但保持简单
                break
            if m.startswith("b.") or m.startswith("cb") or m.startswith("tb"):
                t = int(i.op_str.rsplit("#", 1)[1], 16)
                if t not in is_entry:
                    stack.append(t)
                else:
                    seen_branch_out = True
                a += 4
                continue
            # 其它控制流(ccmp 等不影响)
            a += 4
    if seen_branch_out:
        f.deps.add("branch-to-other-entry")
    return f


def main():
    ap = argparse.ArgumentParser(description="E17 候选函数静态筛选")
    ap.add_argument("libapp")
    ap.add_argument("--siglog", required=True, help="billd_e10sig.log 路径")
    ap.add_argument("--out", default="unicorn_poc/e17_out")
    ap.add_argument("--top", type=int, default=12, help="Tier B 输出前 N 个")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    data, syms, file_off = load_elf_text(args.libapp)
    start = syms["_kDartIsolateSnapshotInstructions"][0]
    end = start + syms["_kDartIsolateSnapshotInstructions"][1]
    code_start = start + 0x80  # 指令区头部之后的第一条指令(实测 0x2269c0)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    md.skipdata = True
    ins = {i.address: i for i in md.disasm(data[code_start:file_off(start) + (end - start)], code_start)}
    entries = sorted({int(i.op_str[1:], 16) for i in ins.values() if i.mnemonic == "bl"
                      and i.op_str.startswith("#0x") and start <= int(i.op_str[1:], 16) < end})
    es = set(entries)
    callers = collections.defaultdict(list)
    for i in ins.values():
        if i.mnemonic == "bl" and i.op_str.startswith("#0x"):
            t = int(i.op_str[1:], 16)
            if t in es:
                callers[t].append(i.address)

    funcs = [descend(e, ins, es) for e in entries]

    def tier(f):
        if f.calls or f.deps or f.simd:
            return None
        if f.ret_count == 0:
            return None
        return f

    log_path = os.path.join(args.out, "e17_candidates.log")
    log = open(log_path, "w", encoding="utf-8")

    def out(s=""):
        print(s)
        log.write(s + "\n")

    out("E17 候选函数静态筛选 —— %s" % args.libapp)
    out("时间: %s" % datetime.datetime.now().isoformat(timespec="seconds"))
    out("libapp.so sha256: %s" % hashlib.sha256(data).hexdigest())
    out("指令区: vaddr [0x%x, 0x%x),线性反汇编 %d 条" % (code_start, end, len(ins)))
    out("bl 直接调用目标(入口候选): %d 个" % len(entries))
    out("")
    out("Tier B 分类统计(bl 目标入口,按 调用/栈帧/Runtime寄存器/ret)")
    cnt = collections.Counter()
    for f in funcs:
        frame = any("x15" in ins[a].op_str for a in f.addrs)
        cnt["%s | %s | %s | %s" % (
            "calls" if f.calls else "leaf  ",
            "frame  " if frame else "noframe",
            "rt-regs" if f.deps else "no-rt  ",
            "ret" if f.ret_count else "no-ret")] += 1
    for k, v in sorted(cnt.items(), key=lambda kv: -kv[1]):
        out("  %-44s %6d" % (k, v))

    leaves = [f for f in funcs if not f.calls and not f.deps and not f.simd and f.ret_count]
    out("")
    out("Tier B: 无调用、无 Runtime 寄存器(x26/x27/x22/x28/x21/x24)、以 ret 结束的函数: %d 个" % len(leaves))
    noref = [f for f in leaves if f.mem == 0]
    out("  其中完全不访存的纯寄存器函数: %d 个" % len(noref))
    out("  只读内存(有 load 无 store): %d 个" % len([f for f in leaves if f.mem and f.writes_mem == 0]))
    out("  含 store: %d 个" % len([f for f in leaves if f.writes_mem]))
    out("")

    def argregs(f):
        s = set()
        for a in f.addrs:
            try:
                rd, _ = ins[a].regs_access()
            except Exception:
                continue
            s |= {ins[a].reg_name(r) for r in rd}
        return [r for r in ARG_REGS if r in s]

    leaves.sort(key=lambda f: (f.mem > 0, f.writes_mem > 0, len(f.addrs)))
    chosen = leaves[:args.top]
    out("Tier B 前 %d 个候选(按 不访存 > 指令数 排序)" % len(chosen))
    tb = []
    for n, f in enumerate(chosen, 1):
        lo, hi = min(f.addrs), max(f.addrs) + 4
        span = hi - lo
        out("")
        out("  [B%02d] entry=0x%x  范围 [0x%x,0x%x) %d 字节,可达指令 %d 条" % (n, f.entry, lo, hi, span, len(f.addrs)))
        out("        访存操作数 %d(含 store %d)  调用: 无  Runtime 寄存器: 无  ret: %d 处" % (
            f.mem, f.writes_mem, f.ret_count))
        out("        读到的参数寄存器(按 Dart 约定推断): %s" % " ".join(argregs(f)))
        out("        名字: 未知(静态无法把名字对应到入口)")
        dis = []
        for a in sorted(f.addrs):
            i = ins[a]
            line = "        0x%06x: %-8s %s" % (a, i.mnemonic, i.op_str)
            out(line)
            dis.append(dict(va=hex(a), bytes=i.bytes.hex(), text="%s %s" % (i.mnemonic, i.op_str)))
        call_sites = []
        for c in sorted(callers[f.entry])[:3]:
            ctx = ["0x%x: %s %s" % (j.address, j.mnemonic, j.op_str)
                   for j in md.disasm(data[c - 24:c + 4], c - 24)]
            call_sites.append(dict(site=hex(c), setup=ctx))
            out("        调用点 0x%x(调用前 24 字节):" % c)
            for line in ctx:
                out("            " + line)
        tb.append(dict(id="B%02d" % n, entry=hex(f.entry), range=[hex(lo), hex(hi)], span_bytes=span,
                       insns=len(f.addrs), mem_operands=f.mem, stores=f.writes_mem, rets=f.ret_count,
                       deps=[], arg_regs_read=argregs(f), name=None, name_binding="unverified",
                       caller_count=len(callers[f.entry]), call_sites=call_sites, disasm=dis))

    # ---- Tier A ----
    sig = parse_siglog(args.siglog)
    out("")
    out("Tier A: 有名字/签名、入口未知的候选(来源 %s,共 %d 个闭包 function)" % (args.siglog, len(sig)))
    out("  筛选规则:非混淆名 或 dart: 标准库名;value_params<=2;优先可能为整数语义")
    ta = []
    for r in sig:
        nm = r["name"]
        keep = (not re.match(r"^_[A-Za-z]{2,4}(@|\.)", nm)) or r["lib"].startswith("dart:")
        if not keep:
            continue
        if r["value_params"] > 2:
            continue
        score = (r["lib"].startswith("dart:") is False) + (nm.startswith("_") is True)
        ta.append((score, r))
    ta.sort(key=lambda x: (x[0], x[1]["name"]))
    out("  %-44s %-6s %-6s %-6s %s" % ("name", "value", "fixed", "named", "lib"))
    tier_a = []
    for score, r in ta[:40]:
        out("  %-44s %-6d %-6d %-6d %s" % (r["name"], r["value_params"], r["fixed"], r["named"], r["lib"]))
        tier_a.append(r)

    report = dict(
        experiment="E17", stage="candidate_functions",
        generated=datetime.datetime.now().isoformat(timespec="seconds"),
        input=dict(libapp=os.path.abspath(args.libapp), sha256=hashlib.sha256(data).hexdigest(),
                   siglog=os.path.abspath(args.siglog)),
        note=LOAD_BASE_NOTE,
        dart_regs=DART_REGS,
        stats=dict(insns=len(ins), bl_entry_candidates=len(entries), leaf_nortregs_ret=len(leaves),
                   pure_register=len(noref), readonly_mem=len([f for f in leaves if f.mem and f.writes_mem == 0]),
                   with_store=len([f for f in leaves if f.writes_mem])),
        tier_b=tb,
        tier_a=tier_a,
        tier_a_entry_status="unknown: 现有真机资料不含入口地址;名字<->入口绑定未验证",
    )
    jp = os.path.join(args.out, "e17_report.json")
    json.dump(report, open(jp, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    out("")
    out("报告: %s" % jp)
    log.close()


if __name__ == "__main__":
    sys.exit(main())
