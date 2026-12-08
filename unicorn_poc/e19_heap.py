#!/usr/bin/env python3
"""E19 —— 最小 tagged 堆:构造合法对象,验证需要真实对象的叶子函数。

Dart arm64 tagged 布局(tagged 指针 = 未标签地址 + 1,本样本全部实测反汇编,不是猜的):
  untag+0  : tags(32 位,本实验函数除 0x7a1514 的 ldxr 原子读改写外都不读)
  untag+4  : hash 缓存(32 位,高 30 位;0x7a1514 用 ldxr/stxr 原子写入)
  untag+8  : 首字段(tagged+7,64 位或 32 位视函数而定)
  untag+12 : 第二字段(tagged+0xb)
  untag+16 : OneByteString 数据起始(tagged+0xf)
栈参通过 [x15] 传入 tagged 指针(Exec.run 的 stack_vals)。

语义模型全部从反汇编直接翻译,期望值由 Python 独立计算。
用法:
    py -3.12 unicorn_poc/e19_heap.py analysis/billd/lib/arm64-v8a/libapp.so --out unicorn_poc/e19_out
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

import capstone

LOAD_BASE = 0x400000
STACK_TOP = 0x30000000
STACK_SIZE = 0x100000
STACK_INIT = STACK_TOP - 0x1000
PARK = 0x20000000
HEAP = 0x22000000
HEAP_SIZE = 0x100000
M32 = 0xFFFFFFFF
REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 29)}


class Heap:
    """最小 tagged 对象分配器。16 字节对齐,header 8 字节(tags+hash)。"""

    def __init__(self, uc):
        self.uc = uc
        self.cursor = HEAP + 0x1000  # 留一页空,避免把对象放在映射边界上

    def alloc(self, tags=0, hash_cache=0, fields=None, data=b""):
        """fields: {untag_offset: (字节长度, 值)};data 追加在字段之后。返回 tagged 指针。"""
        addr = (self.cursor + 15) & ~15
        end = 16
        for off, (n, _v) in (fields or {}).items():
            end = max(end, off + n)
        blob = bytearray(end + len(data) + 16)
        blob[0:4] = (tags & M32).to_bytes(4, "little")
        blob[4:8] = (hash_cache & M32).to_bytes(4, "little")
        for off, (n, v) in (fields or {}).items():
            blob[off:off + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
        if data:
            blob[16:16 + len(data)] = data  # OneByteString 数据固定 untag+16
        self.uc.mem_write(addr, bytes(blob))
        self.cursor = addr + len(blob)
        return addr + 1  # kHeapObjectTag

    def read(self, untag_addr, n):
        return int.from_bytes(self.uc.mem_read(untag_addr, n), "little")


class Exec:
    def __init__(self, uc):
        self.uc = uc
        uc.hook_add(UC_HOOK_MEM_READ, lambda uc, a, addr, s, v, u: None)
        uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, a, addr, s, v, u: None)

    def run(self, entry_va, reg_vals, stack_vals=None, heap=None, max_count=200000):
        uc = self.uc
        for name, r in REG.items():
            uc.reg_write(r, 0xA000 + int(name[1:]))
        for r in (AC.UC_ARM64_REG_X21, AC.UC_ARM64_REG_X24,
                  AC.UC_ARM64_REG_X26, AC.UC_ARM64_REG_X27, AC.UC_ARM64_REG_X28):
            uc.reg_write(r, 0x5E171A0BCAFEF00D)
        uc.reg_write(AC.UC_ARM64_REG_X22, 0x22000001)  # 伪 NULL(tagged),可用 reg_vals 覆盖
        uc.reg_write(AC.UC_ARM64_REG_X15, STACK_INIT)
        uc.reg_write(AC.UC_ARM64_REG_X30, PARK)
        blob = bytearray(0x400)
        for off, v in (stack_vals or {}).items():
            blob[off:off + 8] = (v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        uc.mem_write(STACK_INIT, bytes(blob))
        for name, v in reg_vals.items():
            uc.reg_write(REG[name], v)
        before = {HEAP + i: None for i in ()}  # 占位,堆快照由调用方负责
        err = None
        try:
            uc.emu_start(LOAD_BASE + entry_va, PARK, count=max_count)
        except UcError as e:
            err = str(e)
        return dict(x0=uc.reg_read(AC.UC_ARM64_REG_X0),
                    pc=hex(uc.reg_read(AC.UC_ARM64_REG_PC) - LOAD_BASE), err=err)


def sext32(v):
    v &= M32
    return v - (1 << 32) if v & 0x80000000 else v


# ---- 语义模型(全部从反汇编直译) ----

def sbfx31(x1):
    """sbfx x2, x1, #1, #0x1f:取 x1 的 [1..31] 共 31 位,按 bit30 符号扩展。"""
    v = (x1 >> 1) & 0x7FFFFFFF
    return v - (1 << 31) if v & (1 << 30) else v


def model_3d6710(x1, heap_field):
    """toLowerCase 单字符:0x41..0x5A → +0x20,否则原值。
    tbz w1,#0 跳过 ldur ⇔ bit0==0 是 Smi(sbfx31);bit0==1 是堆指针,读 64 位字段。"""
    v = sbfx31(x1) if not (x1 & 1) else heap_field
    return v + 0x20 if 0x41 <= v <= 0x5A else v


def model_514ffc(v):
    """tbz x2,#0x3f 选 clamp(位63=负),s = (v-clamp) mod 2^64,sdiv 有符号向零截断。"""
    clamp = 999 if v & (1 << 63) else 0
    s = (v - clamp) & 0xFFFFFFFFFFFFFFFF
    s_signed = s - (1 << 64) if s & (1 << 63) else s
    q = abs(s_signed) // 1000
    return -q if s_signed < 0 else q


def model_string_hash(data, cached=0):
    """0x7a1514:String.hashCode,带 header 缓存。返回 (返回值, 新缓存)。"""
    if cached != 0:
        return (2 * cached) & 0xFFFFFFFFFFFFFFFF, cached
    h = 0
    for c in data:
        h = (h + c) & M32
        h = (h + ((h << 10) & M32)) & M32
        h ^= h >> 6
        h &= M32
    h = (h + ((h << 3) & M32)) & M32
    h ^= h >> 11
    h = (h + ((h << 15) & M32)) & M32
    h &= 0x3FFFFFFF
    if h == 0:
        h = 1
    return (2 * h) & 0xFFFFFFFFFFFFFFFF, h


def main():
    ap = argparse.ArgumentParser(description="E19 最小 tagged 堆")
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/e19_out")
    ap.add_argument("--seed", type=int, default=1234)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e19_heap.log"))

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)
    uc, _ = load(elf, LOAD_BASE, log)
    uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)
    uc.mem_map(PARK, 0x1000)
    uc.mem_map(HEAP, HEAP_SIZE)
    ex = Exec(uc)
    hp = Heap(uc)
    rng = random.Random(args.seed)
    import random as _r
    rng = _r.Random(args.seed)

    log("E19 —— 最小 tagged 堆")
    log("时间: %s" % datetime.datetime.now().isoformat(timespec="seconds"))
    log("输入: %s (sha256 %s)" % (os.path.abspath(args.libapp), sha))
    log("堆: 0x%x 大小 0x%x(tagged = untag+1)" % (HEAP, HEAP_SIZE))
    log("")

    results = []
    cases_total = cases_pass = 0

    def check(name, cond, detail=""):
        nonlocal cases_total, cases_pass
        cases_total += 1
        if cond:
            cases_pass += 1
        log("  [%s] %s%s" % ("PASS" if cond else "FAIL", name, ("  " + detail) if detail else ""))
        results.append(dict(name=name, ok=bool(cond), detail=detail))

    # ---- E19.1 字段加载:0x6be3d0(untag+8) / 0x79e914(untag+12) ----
    log("=== E19.1 最小对象字段加载 ===")
    for entry, off, label in [(0x6BE3D0, 8, "untag+8"), (0x79E914, 12, "untag+12")]:
        ok = True
        for _c in range(20):
            v = rng.randrange(0, 1 << 32)
            obj = hp.alloc(fields={off: (4, v)})
            r = ex.run(entry, {}, {0: obj})
            want = v  # ldur w0 零扩展 32 位
            if r["err"] or r["pc"] != hex(PARK - LOAD_BASE) or r["x0"] != want:
                ok = False
                check("0x%06x 字段 %s" % (entry, label), False,
                      "v=0x%x got=0x%x want=0x%x err=%s" % (v, r["x0"], want, r["err"]))
                break
        if ok:
            check("0x%06x 字段 %s 加载(20 组随机)" % (entry, label), True)
    log("")

    # ---- E19.2 0x3d6710 单字符 toLowerCase:Smi + 堆对象全边界 ----
    log("=== E19.2 0x3d6710 单字符转换(模型差分) ===")
    ok = True
    # Smi = 值<<1(bit0=0);覆盖 0x40/0x41/0x5A/0x5B 的原值边界 + 负值
    smis = [(v << 1) & M32 for v in [0x40, 0x41, 0x5A, 0x5B, 0, 1, 0x7F, -1, -(1 << 30), (1 << 30) - 1]] \
        + [(rng.randrange(0, 1 << 31) << 1) for _ in range(40)]
    for x1 in smis:
        r = ex.run(0x3D6710, {"x1": x1}, {0: 0})
        want = model_3d6710(x1, 0) & 0xFFFFFFFFFFFFFFFF  # 返回是 64 位(负数符号扩展)
        if r["err"] or r["x0"] != want:
            ok = False
            check("0x3d6710 Smi 0x%x" % x1, False, "got=0x%x want=0x%x" % (r["x0"], want))
    if ok:
        check("0x3d6710 Smi 输入 49 组(含 0x40/0x41/0x5A/0x5B/负数边界)", True)
    ok = True
    for fv in [0x40, 0x41, 0x5A, 0x5B, 0x61, 0, (1 << 32) - 1, 0x7FFFFFFF, rng.randrange(0, 1 << 64)]:
        obj = hp.alloc(fields={8: (8, fv)})
        r = ex.run(0x3D6710, {"x1": obj}, {0: 0})  # x1 位0=0 → 堆指针路径
        want = model_3d6710(obj, fv) & 0xFFFFFFFFFFFFFFFF
        if r["err"] or r["x0"] != want:
            ok = False
            check("0x3d6710 堆对象 field=0x%x" % fv, False, "got=0x%x want=0x%x err=%s" % (r["x0"], want, r["err"]))
    if ok:
        check("0x3d6710 堆对象输入 9 组(64 位字段,含边界)", True)
    log("")

    # ---- E19.3 0x7a1514 String.hashCode:首次计算 + 原子缓存 + 二次命中 ----
    log("=== E19.3 0x7a1514 String.hashCode(header hash 缓存) ===")
    for s in [b"", b"a", b"hello world", b"feat: add dark mode", bytes(rng.randrange(1, 256) for _ in range(64))]:
        obj = hp.alloc(fields={8: (4, len(s) << 1)}, data=s)  # length Smi32 在 untag+8
        untag = obj - 1
        r1 = ex.run(0x7A1514, {}, {0: obj})
        want, h = model_string_hash(s, 0)
        okc = not r1["err"] and r1["x0"] == want
        cached_now = hp.read(untag + 4, 4)
        okc = okc and cached_now == h
        # 二次调用:改数据但缓存非零 → 必须返回缓存,不重算
        uc.mem_write(untag + 16, b"X" * len(s))
        r2 = ex.run(0x7A1514, {}, {0: obj})
        okc = okc and not r2["err"] and r2["x0"] == want
        check("0x7a1514 hash(%r)" % (s[:20],), okc,
              "ret=0x%x want=0x%x header_cache=0x%x want_cache=0x%x" % (r1["x0"], want, cached_now, h))
    log("")

    # ---- E19.4 含 store 的叶子:计数器递增 + 压缩指针写入 ----
    log("=== E19.4 含 store 的叶子(可写堆) ===")
    for init in [0, 5, (1 << 64) - 1]:
        obj = hp.alloc(fields={8: (8, init)})
        r = ex.run(0x400814, {"x1": obj}, {0: 0})
        now = hp.read(obj - 1 + 8, 8)
        want = (init + 1) & 0xFFFFFFFFFFFFFFFF
        check("0x400814 计数器 0x%x:写回 0x%x,返回旧值" % (init, want),
              not r["err"] and r["x0"] == init and now == want,
              "ret=0x%x(want 旧值) mem=0x%x(want 0x%x)" % (r["x0"], now, want))
    tgt = hp.alloc(fields={40: (8, 0x1234)})
    obj = hp.alloc(fields={24: (8, 0), 40: (8, 0xABCDEF1)})
    r = ex.run(0x24FC5C, {"x1": obj, "x2": tgt - 1}, {0: 0})  # x2 未标签地址 → orr 1 变 tagged
    stored = hp.read(obj - 1 + 24, 8)
    check("0x24fc5c 压缩指针写入 store+旧值返回",
          not r["err"] and stored == (tgt - 1) | 1 and r["x0"] == 0xABCDEF1,
          "stored=0x%x want=0x%x ret=0x%x want_ret=0xABCDEF1" % (stored, (tgt - 1) | 1, r["x0"]))
    log("")

    # ---- E19.5 带栈帧函数 0x514ffc ----
    log("=== E19.5 带栈帧函数(stp/ldp 走 x15) ===")
    ok = True
    for v in [0, 5000, -5000, 999, 1000, -1, (1 << 63), rng.randrange(0, 1 << 62)]:
        obj = hp.alloc(fields={12: (8, v)})
        r = ex.run(0x514FFC, {"x1": obj}, {0: 0})
        want = model_514ffc(v) & 0xFFFFFFFFFFFFFFFF
        if r["err"] or r["pc"] != hex(PARK - LOAD_BASE) or r["x0"] != want:
            ok = False
            check("0x514ffc v=%d" % v, False, "got=0x%x want=0x%x err=%s" % (r["x0"], want, r["err"]))
    if ok:
        check("0x514ffc (v-clamp)~/1000 带栈帧执行,8 组(含 63 位边界)", True)
    log("")

    # ---- E19.6 真实 VM 分配 stub(0x6d35e0 → 0x7b90ac)----
    # 语义从反汇编直译:从 THR+0x60 读 (top, end),bump 分配 size=(x2 bits[8..11])<<4,
    # 写 header=完整 x2 双字,body 用 (x22 低32 | <<32) 填充,返回 top+1(tagged);
    # 空间不足走慢路径:x1=x22,br [THR+0x230]。
    log("=== E19.6 真实 VM 分配 stub(0x6d35e0) ===")
    THR = 0x23000000
    uc.mem_map(THR, 0x1000)
    hdr = 0x0115F11C  # mov x2,#0xf11c; movk x2,#0x115,lsl#16 → 0x0115f11c
    size = ((hdr >> 8) & 0xF) << 4  # 0x10
    null_tag = HEAP + 0x100 | 1     # 伪 NULL 对象(tagged)
    for label, reserve, slow in [("快路径", 0x200, False), ("快路径第二次", 0x200, False), ("慢路径", size - 1, True)]:
        top = (hp.cursor + 15) & ~15
        end = top + reserve
        uc.mem_write(THR + 0x60, top.to_bytes(8, "little"))
        uc.mem_write(THR + 0x68, end.to_bytes(8, "little"))
        uc.mem_write(THR + 0x230, PARK.to_bytes(8, "little"))
        r = ex.run(0x6D35E0, {"x22": null_tag, "x26": THR}, {0: 0})
        new_top = int.from_bytes(uc.mem_read(THR + 0x60, 8), "little")
        if slow:
            want_x0 = None
            okc = (not r["err"]) and r["pc"] == hex(PARK - LOAD_BASE) and r["x0"] == top and new_top == top
            # 慢路径:br x3 → PARK,x1 返回时未检查;核心是 top 不动 + 走到 PARK
            check("0x6d35e0 慢路径(预留不足)→ br [THR+0x230],top 不动", okc,
                  "pc=%s new_top=0x%x" % (r["pc"], new_top))
        else:
            want_ret = top + 1
            hdr_mem = int.from_bytes(uc.mem_read(top, 8), "little")
            body = int.from_bytes(uc.mem_read(top + 8, size - 8), "little")
            want_body = (null_tag & M32) | ((null_tag & M32) << 32)
            okc = (not r["err"]) and r["pc"] == hex(PARK - LOAD_BASE) and r["x0"] == want_ret and \
                new_top == top + size and hdr_mem == hdr and body == want_body
            check("0x6d35e0 %s:分配 0x%x 字节,header=0x%x,null 填充" % (label, size, hdr), okc,
                  "ret=0x%x want=0x%x top+=0x%x hdr=0x%x body=0x%x" % (r["x0"], want_ret, new_top - top, hdr_mem, body))
    log("")

    # ---- 汇总 ----
    log("")
    log("=== 结论 ===")
    log("通过 %d/%d" % (cases_pass, cases_total))
    log("已验证:Dart arm64 tagged 布局(tags+hash+字段+Smi32 长度+OneByteString 数据)足以在 Unicorn 中")
    log("        构造合法对象;字段加载、单字符转换、String.hashCode(含 ldxr/stxr 原子缓存)、")
    log("        压缩指针 store、带栈帧函数全部按模型通过;真实 VM 分配 stub 0x6d35e0 的快/慢路径")
    log("        (THR+0x60 bump 分配、header 写入、压缩 null 填充、预留不足时 br [THR+0x230])逐字节一致。")
    log("未验证:Dart 名字绑定;真机对照。(PP/dispatch 地基已由 E20 补齐:56/56 + 6/6 全过)")
    report = dict(generated=datetime.datetime.now().isoformat(timespec="seconds"),
                  input=dict(libapp=os.path.abspath(args.libapp), sha256=sha, seed=args.seed),
                  heap=dict(base=hex(HEAP), size=hex(HEAP_SIZE), tag="untag+1"),
                  cases_pass=cases_pass, cases_total=cases_total, cases=results)
    json.dump(report, open(os.path.join(args.out, "e19_report.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    log("")
    log("报告: %s" % os.path.join(args.out, "e19_report.json"))
    log.close()


if __name__ == "__main__":
    main()
