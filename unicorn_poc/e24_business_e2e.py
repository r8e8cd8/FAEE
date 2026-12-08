#!/usr/bin/env python3
"""E24 —— App 私有业务函数真实语义端到端执行（M1 里程碑）。

与 E23 的本质区别:
- E23 是 core 函数 identityHashCode + 沙箱构造的 dispatch 验证桩,
  只证明"调用链机制",不证明业务语义。
- E24 是 BilldDesk 自有库 lib=pri 的真实业务函数 ddg(fn=00398381,
  真机 e9closure 入口 0x3d66c8),执行 libapp.so 真实机器码,
  与真机 e9invoke 逐值对照 —— 证明"业务语义正确"。

ddg 的真实语义(由静态反汇编独立得出,并由真机 18 组输入验证):
  ddg.inner @ 0x3d6710:
    sbfx x2, x1, #1, #31          ; 解 Smi: x2 = int
    cmp x2, #0x41 ('A'); cmp x2, #0x5a ('Z')
    if 'A' <= x2 <= 'Z': x0 = x2 + 0x20   ; 大写转小写
    else:                 x0 = x2
  => f(x) = x + 32 if 65<=x<=90 else x   (ASCII 大写转小写)

调用链(全部 libapp.so 真实机器码):
  0x3d66c8  stp x29,x30,[x15,#-0x10]!    ; 建帧
            ldr x16,[x26,#0x48]; cmp; b.ls  ; THR 栈阈值
            ldr x1,[x29,#0x10]            ; 取 Smi 参数
            bl 0x3d6710                   ; 内层:大写转小写
            mov x2,x0; sbfiz x0,x2,#1,#31 ; Smi 编码返回
            cmp; b.eq; [bl 0x7ba44c boxing - 小整数不走]
            ldp; ret
  0x3d6710  (见上)

调用约定:参数是 Smi 编码 x1 = value<<1,经 [x29,#0x10] 传入;
          返回值 x0 是 Smi 编码 result<<1,需 >>1 解码。
          纯整数函数 —— 不需要 PP/dispatch/对象池。

真机 truth(analysis/new_device/ddg_truth.log + ddg_letters.log,18 组):
  0->0, 1->1, 2->2, 7->7, 42->42, -5->-5, 100->100, 255->255, 1000->1000, 65536->65536
  65->97('A'->'a'), 66->98, 90->122, 97->97, 122->122, 64->64, 91->91, 32->32

用法:
    py -3.12 unicorn_poc/e24_business_e2e.py analysis/billd/lib/arm64-v8a/libapp.so \
        --out unicorn_poc/e24_out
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

ENTRY = 0x3D66C8          # ddg — BilldDesk lib=pri, 真机 e9closure 入口
INNER = 0x3D6710          # ddg.inner — 大写转小写语义
BOXING = 0x7BA44C         # Smi 无法表示时的堆分配路径(小整数不走)

REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 31)}

BREAKPOINTS = {
    ENTRY: "ddg.entry",
    INNER: "ddg.inner.semantics",
}

# 真机 e9invoke 逐值 truth: (输入 int, 期望输出 int, 说明)
TRUTH = [
    (0, 0, "zero"),
    (1, 1, "identity small"),
    (2, 2, "identity small"),
    (7, 7, "identity small"),
    (42, 42, "identity mid"),
    (-5, -5, "negative"),
    (100, 100, "identity"),
    (255, 255, "identity"),
    (1000, 1000, "identity"),
    (65536, 65536, "identity large"),
    (65, 97, "A->a"),
    (66, 98, "B->b"),
    (90, 122, "Z->z"),
    (97, 97, "a stays"),
    (122, 122, "z stays"),
    (64, 64, "@ unchanged"),
    (91, 91, "[ unchanged"),
    (32, 32, "space unchanged"),
]


def smi_encode(v):
    return (v << 1) & 0xFFFFFFFFFFFFFFFF


def smi_decode(x):
    # 算术右移 1(64 位有符号)
    x &= 0xFFFFFFFFFFFFFFFF
    if x & (1 << 63):
        x -= (1 << 64)
    return x >> 1


def run_one(data, elf, value, with_trace=False, quiet_log=None):
    """独立新 Unicorn 实例执行 ddg(value),返回解码后的 int 与可选断点快照。"""
    uc, segs = load(elf, LOAD_BASE, quiet_log)
    for base, size in ((STACK_TOP - STACK_SIZE, STACK_SIZE), (PARK, 0x1000),
                       (THR, THR_SIZE)):
        uc.mem_map(base, size)

    # THR 栈阈值:x15 > [x26+0x48] 才走快路径
    uc.mem_write(THR + 0x48, struct.pack("<Q", 0))
    # 参数放 [x29,#0x10]:进时 x15=STACK_INIT,stp 后 x29=STACK_INIT-0x10,
    # 故 [x29+0x10]=[STACK_INIT]=Smi(value)
    uc.mem_write(STACK_INIT, struct.pack("<Q", smi_encode(value)))
    uc.mem_write(STACK_INIT + 0x10, b"\x00" * 0x100)

    for name, r in REG.items():
        uc.reg_write(r, 0xA000 + int(name[1:]))
    uc.reg_write(AC.UC_ARM64_REG_X26, THR)          # THR
    uc.reg_write(AC.UC_ARM64_REG_X15, STACK_INIT)   # Dart SP
    uc.reg_write(AC.UC_ARM64_REG_X30, PARK)         # LR 停靠页

    trace = []
    hit_inner = [False]

    def hook_code(uc, addr, size, ud):
        va = addr - LOAD_BASE
        if va in BREAKPOINTS:
            x1 = uc.reg_read(AC.UC_ARM64_REG_X1)
            snap = dict(bp=BREAKPOINTS[va], va=hex(va),
                        x0=uc.reg_read(AC.UC_ARM64_REG_X0),
                        x1=x1, x2=uc.reg_read(AC.UC_ARM64_REG_X2),
                        x15=uc.reg_read(AC.UC_ARM64_REG_X15),
                        x29=uc.reg_read(AC.UC_ARM64_REG_X29),
                        x30=uc.reg_read(AC.UC_ARM64_REG_X30))
            if va == INNER:
                hit_inner[0] = True
                snap["smi_arg"] = smi_decode(x1)
            trace.append(snap)

    h = uc.hook_add(UC_HOOK_CODE, hook_code)
    err = None
    try:
        uc.emu_start(LOAD_BASE + ENTRY, PARK, count=50000)
    except UcError as e:
        err = str(e)
    uc.hook_del(h)

    x0 = uc.reg_read(AC.UC_ARM64_REG_X0)
    pc = uc.reg_read(AC.UC_ARM64_REG_PC)
    return dict(value=value, decoded=smi_decode(x0), x0=hex(x0),
                reached_park=(pc == PARK), err=err,
                inner_hit=hit_inner[0], trace=trace if with_trace else [])


def main():
    ap = argparse.ArgumentParser(description="E24 App 私有业务函数真实语义端到端")
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/e24_out")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e24.log"))

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)
    quiet_log = Logger(os.path.join(args.out, "e24_loader.log"))

    log("E24 —— App 私有业务函数 ddg 真实语义端到端执行 (M1)")
    log("输入: %s (sha256 %s)" % (args.libapp, sha[:16]))
    log("目标: ddg @ 0x%x (fn=00398381, lib=pri, 真机 e9closure 入口)" % ENTRY)
    log("内层: 0x%x (大写转小写真实语义)" % INNER)
    log("逐值对照: %d 组真机 e9invoke truth" % len(TRUTH))
    log("")

    cases = []
    all_ok = True
    for i, (value, want, note) in enumerate(TRUTH):
        r = run_one(data, elf, value, with_trace=(i == 0), quiet_log=quiet_log)
        ok = (r["err"] is None and r["reached_park"] and r["inner_hit"]
              and r["decoded"] == want)
        all_ok = all_ok and ok
        cases.append(dict(input=value, want=want, note=note,
                          got=r["decoded"], ok=ok, reached_park=r["reached_park"],
                          inner_hit=r["inner_hit"], err=r["err"],
                          x0=r["x0"], trace=r["trace"]))
        log("  ddg(%d) -> %d (want %d, %s) %s  [%s]" % (
            value, r["decoded"], want, note, "ok" if ok else "FAIL", r["x0"]))
        if i == 0 and r["trace"]:
            log("    --- 断点快照(value=%d) ---" % value)
            for t in r["trace"]:
                log("      [%s] va=%s x0=0x%x x1=0x%x x2=0x%x x29=0x%x x30=0x%x%s" % (
                    t["bp"], t["va"], t["x0"], t["x1"], t["x2"], t["x29"], t["x30"],
                    (" smi_arg=%d" % t["smi_arg"]) if "smi_arg" in t else ""))

    passed = sum(1 for c in cases if c["ok"])
    log("")
    log("=== E24 结论: %s (%d/%d) ===" % ("PASS" if all_ok else "FAIL", passed, len(TRUTH)))

    report = dict(
        experiment="E24: App 私有业务函数真实语义端到端执行 (M1)",
        time=datetime.datetime.now().isoformat(timespec="seconds"),
        verdict="PASS" if all_ok else "FAIL",
        passed=passed, total=len(TRUTH),
        input=dict(libapp=args.libapp, sha256=sha),
        target=dict(name="ddg", fn="00398381", lib="pri", entry=hex(ENTRY),
                    inner=hex(INNER), semantic="ASCII uppercase->lowercase"),
        truth_source="analysis/new_device/ddg_truth.log, ddg_letters.log (真机 e9invoke 18 组)",
        cases=cases,
        limits=[
            "ddg 是纯整数函数,不依赖 PP/dispatch/对象池;复杂对象参数函数未覆盖",
            "输入/输出为 Smi 编码;堆分配对象返回值(boxing 路径 0x7ba44c)未走到",
            "真机 truth 来自同版本 libapp.so,跨版本偏移需重新 profile-build",
            "断点查看 ARM64 寄存器,非 Dart 变量",
        ])
    with open(os.path.join(args.out, "e24_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(("PASS" if all_ok else "FAIL"), "%d/%d" % (passed, len(TRUTH)))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
