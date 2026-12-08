#!/usr/bin/env python3
"""E20b —— dispatch(x21) 表最小模型:让真实 Dart AOT 机器码做 megamorphic 调用。

目标 0x5dfbc0(13 指令):
    stp x29,x30,[x15,#-0x10]! ; mov x29,x15
    ldr x16,[x26,#0x48] ; cmp x15,x16 ; b.ls <stack_check>   <- THR 栈溢出检查
    ldur x0,[x1,#-1]                                         <- 对象 header(tagged x1 -1)
    ubfx x0,x0,#0xc,#0x14                                    <- 提取 cid(header bits 12..31)
    add x30,x0,#0xd72                                        <- cid + 0xd72 = dispatch 索引
    ldr x30,[x21,x30,lsl#3]                                  <- 从 dispatch 表取目标地址
    blr x30                                                  <- 调用
    mov x15,x29 ; ldp x29,x30,[x15],#0x10 ; ret

Dart AOT 约定:x21 = DISPATCH_TABLE_REG。dispatch 表是 uint64* 数组,
条目 = 目标函数绝对地址。本实验构造最小 dispatch 表 + THR 栈检查,
把索引 0..N 的条目指向一个 mock 目标(直接 ret 的函数),让真实机器码
走完 dispatch->blr->返回链路。

THR(x26) 栈检查:ldr x16,[x26,#0x48]; cmp x15,x16; b.ls 走冷路径。
需要 THR+0x48 放一个低地址(如 0),使 x15 > 0 不跳转。
unnag 对象 header:x1 = obj+1,ldur [x1,#-1] = [obj] = header。
header bits[12..31] = cid (E19 已确立 header 低 12 位 tags、高 20 位 cid 区)。

用法:
    py -3.12 unicorn_poc/e20_dispatch.py analysis/billd/lib/arm64-v8a/libapp.so \
        --out unicorn_poc/e20_dispatch_out
"""
from __future__ import annotations
import argparse
import datetime
import hashlib
import json
import os
import struct
import sys

from unicorn import arm64_const as AC
from unicorn import UcError, UC_HOOK_CODE

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, load, Logger

LOAD_BASE = 0x400000
STACK_TOP = 0x30000000
STACK_SIZE = 0x100000
STACK_INIT = STACK_TOP - 0x1000
PARK = 0x20000000
THR = 0x25000000        # 最小 THR 镜像
THR_SIZE = 0x1000
DISPATCH = 0x26000000   # 最小 dispatch 表
DISPATCH_SIZE = 0x100000
HEAP = 0x22000000
HEAP_SIZE = 0x100000
MOCK = 0x27000000       # mock 目标函数页(放 ret = br x30)
MOCK_SIZE = 0x1000
REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 29)}

ENTRY = 0x5DFBC0        # dispatch 目标
CID_BIAS = 0xD72        # add x30,x0,#0xd72
CID_SHIFT = 12          # ubfx #0xc
CID_BITS = 20           # #0x14


def main():
    ap = argparse.ArgumentParser(description="E20b dispatch(x21) 最小模型")
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/e20_dispatch_out")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e20_dispatch.log"))

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)
    uc, segs = load(elf, LOAD_BASE, log)
    uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)
    uc.mem_map(PARK, 0x1000)
    uc.mem_map(THR, THR_SIZE)
    uc.mem_map(DISPATCH, DISPATCH_SIZE)
    uc.mem_map(HEAP, HEAP_SIZE)
    uc.mem_map(MOCK, MOCK_SIZE)

    # mock 目标:ret(br x30 -> 返回到 blr 的下一条)
    uc.mem_write(MOCK, b"\xc0\x03\x5f\xd6")  # ret
    # THR+0x48 放 0(栈检查阈值,x15=STACK_INIT>0 不跳冷路径)
    uc.mem_write(THR + 0x48, struct.pack("<Q", 0))

    log("E20b —— dispatch(x21) 最小模型")
    log("输入: %s (sha256 %s)" % (args.libapp, sha))
    log("THR=0x%x DISPATCH=0x%x MOCK=0x%x" % (THR, DISPATCH, MOCK))
    log("目标 0x%x: cid = header[12..31], idx = cid+0xd72, target = *(x21+idx*8)" % ENTRY)
    log("")

    rows = []
    cid_values = [0, 1, 5, 10, 0x100, 0x800]  # 覆盖索引范围
    for cid in cid_values:
        idx = (cid + CID_BIAS) & 0xFFFFFFFFFFFFFFFF
        # dispatch 表条目放 MOCK 地址
        ent_addr = DISPATCH + idx * 8
        assert DISPATCH <= ent_addr < DISPATCH + DISPATCH_SIZE - 8, hex(ent_addr)
        uc.mem_write(ent_addr, struct.pack("<Q", MOCK))

        # 构造 tagged 对象:header 的 bits[12..31] = cid
        obj = HEAP + 0x8000
        header = (cid & 0xFFFFF) << CID_SHIFT
        uc.mem_write(obj, struct.pack("<Q", header))
        tagged = obj + 1  # kHeapObjectTag

        # 设置寄存器
        for name, r in REG.items():
            uc.reg_write(r, 0xA000 + int(name[1:]))
        for r in (AC.UC_ARM64_REG_X24, AC.UC_ARM64_REG_X26, AC.UC_ARM64_REG_X27,
                  AC.UC_ARM64_REG_X28):
            uc.reg_write(r, 0x5E171A0BCAFEF00D)
        uc.reg_write(AC.UC_ARM64_REG_X22, 0x22000001)   # NULL
        uc.reg_write(AC.UC_ARM64_REG_X21, DISPATCH)     # <<< dispatch 表
        uc.reg_write(AC.UC_ARM64_REG_X26, THR)          # <<< THR
        uc.reg_write(AC.UC_ARM64_REG_X15, STACK_INIT)
        uc.reg_write(AC.UC_ARM64_REG_X30, PARK)
        uc.reg_write(REG["x1"], tagged)                 # 对象参数
        uc.mem_write(STACK_INIT, b"\x00" * 0x400)

        err = None
        mock_hit = [False]
        def hook_code(uc, addr, size, ud):
            if addr == MOCK:
                mock_hit[0] = True
        h = uc.hook_add(UC_HOOK_CODE, hook_code)
        try:
            uc.emu_start(LOAD_BASE + ENTRY, PARK, count=20000)
        except UcError as e:
            err = str(e)
        uc.hook_del(h)

        x0 = uc.reg_read(AC.UC_ARM64_REG_X0)
        pc = uc.reg_read(AC.UC_ARM64_REG_PC)
        # 期望:mock 被调用,x0 保持进入值(0xA001 = x1 初始值? 不,x0 初始 0xA000)
        # 实际 ldur x0,[x1,#-1] 把 header 读入 x0,ubfx 提取 cid,所以返回后 x0 = cid
        want = cid
        ok = (not err) and pc == PARK and mock_hit[0] and x0 == want
        rows.append(dict(cid=cid, idx=hex(idx), entry_addr=hex(ent_addr),
                         x0=hex(x0), want=hex(want), pc=hex(pc - LOAD_BASE),
                         mock_hit=mock_hit[0], err=err, ok=ok))
        log("  cid=0x%-6x idx=0x%-6x -> x0=0x%x(want 0x%x) mock=%s %s%s" % (
            cid, idx, x0, want, mock_hit[0], "PASS" if ok else "FAIL",
            "" if not err else " err=%s" % err))

        # 清理表项
        uc.mem_write(ent_addr, b"\x00" * 8)

    passed = sum(1 for r in rows if r["ok"])
    verdict = "PASS" if passed == len(rows) else "FAIL"
    log("")
    log("=== E20b 结论: %s  %d/%d ===" % (verdict, passed, len(rows)))
    log("最小 dispatch 模型(x21=uint64* 表 + THR 栈阈值)让真实 Dart AOT 机器码")
    log("完成 cid 提取 -> 表查找 -> blr 调用 -> 返回全链路。")
    log("未验证:dispatch 表项的真实来源(快照对象池)、多态分派的选择逻辑。")

    report = dict(experiment="E20b: dispatch(x21) 最小模型",
                  time=datetime.datetime.now().isoformat(timespec="seconds"),
                  input=dict(libapp=args.libapp, sha256=sha),
                  entry=hex(ENTRY), dispatch_base=hex(DISPATCH), mock=hex(MOCK),
                  verdict=verdict, passed=passed, total=len(rows), cases=rows)
    with open(os.path.join(args.out, "e20_dispatch_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(verdict, passed, "/", len(rows))
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
