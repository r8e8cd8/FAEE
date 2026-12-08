#!/usr/bin/env python3
"""E23 —— 真实业务函数端到端执行 + 断点查看内部状态。

这是 NORTH_STAR 第一阶段的第一次尝试:让一个"真机确认入口、带完整调用链"
的真实 Dart AOT 函数,在脱离原 App 的 Unicorn 沙箱里独立执行,并在断点处
记录寄存器快照(可控动态调试的最小形态)。

目标:identityHashCode(object) —— 真机 e9closure 确认入口 0x23e0d8。
调用链(全部来自 libapp.so 真实机器码,反汇编核对):
  0x23e0d8  stp x29,x30,[x15,#-0x10]!      ; 建帧
           ldr x16,[x26,#0x48] ; cmp ; b.ls   ; THR 栈阈值检查
           ldr x16,[x29,#0x10] ; str x16,[x15] ; 取对象参数 -> 栈
           bl 0x23e080                        ; 调用内层
  0x23e080  ldr x0,[x29,#0x10]              ; 取对象
           mov x1,#0x3c ; tbz w0,#0          ; Smi 快路径
           ldur x1,[x0,#-1] ; ubfx cid       ; 堆对象 -> 读 header cid
           str x0,[x15] ; mov x0,x1
           mov x17,#0x592c ; add x30,x0,x17  ; dispatch 索引 = cid + 0x592c
           ldr x30,[x21,x30,lsl#3]            ; 查 dispatch 表
           blr x30                            ; 真实调用目标函数
  返回      mov x15,x29 ; ldp ; ret (两层)

输入对象:E21 真机 dump 的 OneByteString(cid=94),slots 原样重定位。
dispatch 表:为 cid=94 的表项填入 libapp.so 里真实函数 0x692e84(mov x0,#2; ret),
            因此 identityHashCode 的返回值必须是 2 —— 这是可独立验证的期望值。
断点:UC_HOOK_CODE 在四个关键点记录 x0/x1/x15/x29/x30,证明"能看内部状态"。

严格边界(写进报告,不夸大):
- 目标 identityHashCode 是 core 函数,不是 App 私有业务函数;本实验证明的是
  "带调用链+dispatch 的真实函数端到端执行机制",业务函数换入口即可复用。
- dispatch 表是沙箱构造的,只有表项目标取自真实 libapp.so;真实 dispatch 表
  的内容需要快照反序列化,尚未解决。
- 断点看的是 ARM64 寄存器,不是 Dart 变量。

用法:
    py -3.12 unicorn_poc/e23_e2e.py analysis/billd/lib/arm64-v8a/libapp.so \
        --e21 unicorn_poc/e21_out/e21_report.json --out unicorn_poc/e23_out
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
THR = 0x25000000
THR_SIZE = 0x1000
DISPATCH = 0x26000000
DISPATCH_SIZE = 0x100000
PP_BASE = 0x24000000
PP_SIZE = 0x100000
HEAP = 0x22000000
HEAP_SIZE = 0x100000

ENTRY = 0x23E0D8          # identityHashCode, 真机确认入口
INNER = 0x23E080          # 内层 dispatch 调用
CID_BIAS = 0x592C         # add x30,x0,#0x592c
DISPATCH_TARGET = 0x692E84  # libapp.so 真实函数 mov x0,#2; ret
CID_WANT = 94             # E21 dump 的 OneByteString cid
RET_WANT = 2              # dispatch target 的返回值(mov x0,#2 -> Smi 1... 见下)

REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 31)}

# 断点:相对 libapp 的 vaddr -> 标签
BREAKPOINTS = {
    0x23E0D8: "identityHashCode.entry",
    0x23E080: "inner.entry",
    0x23E0BC: "dispatch.target_addr_loaded",   # ldr x30,[x21,x30,lsl#3] 之后
    0x23E0C0: "before_blr",
    DISPATCH_TARGET: "dispatch.target_hit",
    0x23E0FC: "after_inner_return",
}


def reg_snapshot(uc):
    names = ["x0", "x1", "x2", "x15", "x21", "x26", "x27", "x29", "x30", "pc"]
    out = {}
    for n in names:
        if n == "pc":
            r = AC.UC_ARM64_REG_PC
        else:
            r = REG[n]
        out[n] = uc.reg_read(r)
    return out


def main():
    ap = argparse.ArgumentParser(description="E23 真实函数端到端执行 + 断点调试")
    ap.add_argument("libapp")
    ap.add_argument("--e21", default="unicorn_poc/e21_out/e21_report.json")
    ap.add_argument("--out", default="unicorn_poc/e23_out")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e23.log"))

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)
    uc, segs = load(elf, LOAD_BASE, log)
    for base, size in ((STACK_TOP - STACK_SIZE, STACK_SIZE), (PARK, 0x1000),
                       (THR, THR_SIZE), (DISPATCH, DISPATCH_SIZE),
                       (PP_BASE, PP_SIZE), (HEAP, HEAP_SIZE)):
        uc.mem_map(base, size)

    e21 = json.load(open(args.e21, encoding="utf-8"))
    # 取第一组真机 dump 对象
    dump = e21["cases"][0]["dump"]
    slots = {int(k): (int(v, 16) if isinstance(v, str) else int(v))
             for k, v in dump["slots"].items()}
    truth = dump["truth"]

    # 重定位对象到沙箱 HEAP,slots 原样写入
    obj = HEAP + 0x10000
    for off, val in slots.items():
        uc.mem_write(obj + off * 4, struct.pack("<I", val & 0xFFFFFFFF))
    tagged = obj | 1

    # THR 栈阈值:x15 必须 > [x26+0x48] 才走快路径
    uc.mem_write(THR + 0x48, struct.pack("<Q", 0))
    # dispatch 表:cid=94 的表项 -> 真实 libapp 函数 0x692e84
    idx = CID_WANT + CID_BIAS
    ent = DISPATCH + idx * 8
    assert DISPATCH <= ent < DISPATCH + DISPATCH_SIZE - 8
    uc.mem_write(ent, struct.pack("<Q", LOAD_BASE + DISPATCH_TARGET))

    # 栈帧:identityHashCode 从 [x29,#0x10] 取参数。
    # 进入时 x15=STACK_INIT;stp 后 x29=STACK_INIT-0x10,故 [x29+0x10]=[STACK_INIT]=tagged
    uc.mem_write(STACK_INIT, struct.pack("<Q", tagged))
    uc.mem_write(STACK_INIT + 0x10, b"\x00" * 0x100)

    # 寄存器初始化
    for name, r in REG.items():
        uc.reg_write(r, 0xA000 + int(name[1:]))
    uc.reg_write(AC.UC_ARM64_REG_X22, 0x22000001)   # NULL_REG
    uc.reg_write(AC.UC_ARM64_REG_X21, DISPATCH)     # dispatch 表
    uc.reg_write(AC.UC_ARM64_REG_X26, THR)          # THR
    uc.reg_write(AC.UC_ARM64_REG_X27, PP_BASE)      # PP
    uc.reg_write(AC.UC_ARM64_REG_X28, HEAP)         # heap base
    uc.reg_write(AC.UC_ARM64_REG_X15, STACK_INIT)   # Dart SP
    uc.reg_write(AC.UC_ARM64_REG_X30, PARK)         # LR 停靠页

    log("E23 —— 真实业务函数端到端执行 + 断点调试")
    log("输入: %s (sha256 %s)" % (args.libapp, sha))
    log("目标: identityHashCode 0x%x (真机确认入口)" % ENTRY)
    log("对象: %s -> 重定位 0x%x (tagged 0x%x), cid=%d" % (truth, obj, tagged, CID_WANT))
    log("dispatch: idx=0x%x -> 0x%x (真实函数 mov x0,#2; ret)" % (idx, LOAD_BASE + DISPATCH_TARGET))
    log("断点: %s" % ", ".join("0x%x(%s)" % (k, v) for k, v in BREAKPOINTS.items()))
    log("")

    trace = []
    hits = {vaddr: [] for vaddr in BREAKPOINTS}

    def hook_code(uc, addr, size, ud):
        va = addr - LOAD_BASE
        if va in BREAKPOINTS:
            snap = reg_snapshot(uc)
            snap["pc"] = va
            # 参数通过栈帧传递([x29,#0x10])而非 x1;在 inner.entry 处读取实参槽
            if va == INNER:
                frame = uc.reg_read(AC.UC_ARM64_REG_X29)
                snap["arg_slot"] = int.from_bytes(
                    bytes(uc.mem_read(frame + 0x10, 8)), "little")
            hits[va].append(snap)
            trace.append(dict(bp=BREAKPOINTS[va], va=hex(va), regs=snap))

    h = uc.hook_add(UC_HOOK_CODE, hook_code)
    err = None
    try:
        uc.emu_start(LOAD_BASE + ENTRY, PARK, count=50000)
    except UcError as e:
        err = str(e)
    uc.hook_del(h)

    x0 = uc.reg_read(AC.UC_ARM64_REG_X0)
    pc = uc.reg_read(AC.UC_ARM64_REG_PC)

    checks = {
        "no_error": err is None,
        "reached_park": pc == PARK,
        "entry_breakpoint_hit": len(hits[ENTRY]) >= 1,
        "inner_breakpoint_hit": len(hits[INNER]) >= 1,
        "dispatch_target_breakpoint_hit": len(hits[DISPATCH_TARGET]) >= 1,
        "return_value_is_2": x0 == RET_WANT,
        "object_arg_in_frame_at_inner": (len(hits[INNER]) >= 1 and
                                         hits[INNER][0].get("arg_slot") == tagged),
    }
    ok = all(checks.values())

    log("=== 断点快照(可控动态调试) ===")
    for t in trace:
        r = t["regs"]
        extra = ""
        if "arg_slot" in r:
            extra = " arg_slot=0x%x(want 0x%x)" % (r["arg_slot"], tagged)
        log("  [%s] va=%s x0=0x%x x1=0x%x x15=0x%x x29=0x%x x30=0x%x pc=0x%x%s" % (
            t["bp"], t["va"], r["x0"], r["x1"], r["x15"], r["x29"], r["x30"], r["pc"], extra))
    log("")
    log("x0=0x%x (want 0x%x), pc=0x%x, err=%s" % (x0, RET_WANT, pc - LOAD_BASE, err))
    log("=== E23 结论: %s ===" % ("PASS" if ok else "FAIL"))
    for k, v in checks.items():
        log("  %-32s %s" % (k, "ok" if v else "FAIL"))

    report = dict(
        experiment="E23: 真实业务函数端到端执行 + 断点调试",
        time=datetime.datetime.now().isoformat(timespec="seconds"),
        verdict="PASS" if ok else "FAIL",
        input=dict(libapp=args.libapp, sha256=sha, e21_source=args.e21,
                   object_truth=truth, object_reloc=hex(obj),
                   tagged=hex(tagged), cid=CID_WANT),
        target=dict(name="identityHashCode", entry=hex(ENTRY), inner=hex(INNER),
                    dispatch_bias=hex(CID_BIAS), dispatch_target=hex(DISPATCH_TARGET)),
        result=dict(x0=hex(x0), pc=hex(pc - LOAD_BASE), err=err),
        breakpoints=trace, checks=checks, passed=ok,
        limits=[
            "identityHashCode 是 core 函数,本实验验证带调用链的端到端机制,非 App 私有业务函数",
            "dispatch 表为沙箱构造;表项 0x692e84 是我选用的验证桩(mov x0,#2; ret),",
            "  并非 identityHashCode 对 cid=94 真实会调用的 hash 实现;",
            "  返回值 2 验证的是调用链完整性(参数送达->cid 提取->表查找->blr->两层返回),不是 identityHashCode 语义",
            "真实 dispatch 表内容需快照反序列化,尚未解决",
            "断点查看 ARM64 寄存器,非 Dart 变量",
            "设备当前离线,输入对象来自已保存的 E21 真机 dump 快照",
        ])
    with open(os.path.join(args.out, "e23_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(("PASS" if ok else "FAIL"), "x0=", hex(x0), "breakpoints=", len(trace))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
