#!/usr/bin/env python3
"""E20 —— 最小 Object Pool 模型:让真实 Dart AOT 机器码从 PP(x27) 加载常量。

突破口 0x2bde10(3 指令,纯 PP getter):
    add  x0, x27, #0x1c, lsl #12    ; PP + 0x1c000
    ldr  x0, [x0, #0xa8]            ; +0xa8 -> 完整 64 位槽
    ret
即 x0 = *(uint64*)(PP + 0x1c000 + 0xa8)。这是 E17 分类里 1403 个
"函数体用 x27、不用 dispatch(x21)、短小"候选里最短的一个。

Dart AOT arm64 约定(已核对 ref/vm_constants_arm64.h.3.10.8):x27 = PP。
本实验构造最小 PP 数组(一段可读内存),把不同 tagged 值放进槽位,
让真实机器码读出来,验证返回值 == 放入值。不做任何伪造对象/签名。

期望值由 Python 独立按反汇编语义计算,不依赖被测机器码。
用法:
    py -3.12 unicorn_poc/e20_object_pool.py analysis/billd/lib/arm64-v8a/libapp.so \
        --out unicorn_poc/e20_pool_out
"""
from __future__ import annotations
import argparse
import datetime
import hashlib
import json
import os
import random
import struct
import sys

from unicorn import arm64_const as AC
from unicorn import UcError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, load, Logger

LOAD_BASE = 0x400000
STACK_TOP = 0x30000000
STACK_SIZE = 0x100000
STACK_INIT = STACK_TOP - 0x1000
PARK = 0x20000000
PP_BASE = 0x24000000       # Object Pool 最小镜像
PP_SIZE = 0x100000
HEAP = 0x22000000
HEAP_SIZE = 0x100000
REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 29)}

# 目标函数:entry -> (PP 基址偏移 imm, ldr 槽偏移, 描述)
TARGETS = {
    0x2BDE10: (0x1C000, 0xA8, "PP getter -> *(PP+0x1c000+0xa8), 64-bit"),
    0x2EEB48: (0x1C000, 0x548, "PP getter -> *(PP+0x1c000+0x548), 64-bit"),
    0x65ECF8: (0x0C000, 0x9E8, "PP getter -> *(PP+0x0c000+0x9e8), 64-bit"),
    0x6609F0: (0x0C000, 0x3F8, "PP getter -> *(PP+0x0c000+0x3f8), 64-bit"),
    0x3F1EEC: (0x00000, 0x47F8, "PP load + store field -> return null"),
}

# 测试值:覆盖 Smi(tagged 偶数)、堆对象(tagged 奇数)、NULL、0、边界
VALUES = [
    0, 1, 2, 0x10, 0xFFFFFFFF,
    HEAP + 0x1000 | 1,          # 伪 tagged 堆对象
    HEAP + 0x2000 | 1,
    0x22000001,                 # NULL_REG 风格
    0x00000000DEADBEEF,
    0x7FFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
    (1 << 63) | 1,
]


class PP:
    """最小 Object Pool:一段可读内存,按 (imm,off) 写 64 位槽。"""

    def __init__(self, uc):
        self.uc = uc

    def write(self, imm, off, value):
        addr = PP_BASE + imm + off
        assert PP_BASE <= addr < PP_BASE + PP_SIZE - 8, hex(addr)
        self.uc.mem_write(addr, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))


class Exec:
    def __init__(self, uc):
        self.uc = uc

    def run(self, entry, pp_value, max_count=10000):
        uc = self.uc
        for name, r in REG.items():
            uc.reg_write(r, 0xA000 + int(name[1:]))
        # 非目标 Runtime 寄存器写哨兵,验证只用到 PP
        for r in (AC.UC_ARM64_REG_X21, AC.UC_ARM64_REG_X24,
                  AC.UC_ARM64_REG_X26, AC.UC_ARM64_REG_X28):
            uc.reg_write(r, 0x5E171A0BCAFEF00D)
        uc.reg_write(AC.UC_ARM64_REG_X22, 0x22000001)  # NULL_REG
        uc.reg_write(AC.UC_ARM64_REG_X27, PP_BASE)     # <<< 关键:PP
        uc.reg_write(AC.UC_ARM64_REG_X15, STACK_INIT)
        uc.reg_write(AC.UC_ARM64_REG_X30, PARK)
        uc.mem_write(STACK_INIT, b"\x00" * 0x200)
        err = None
        try:
            uc.emu_start(LOAD_BASE + entry, PARK, count=max_count)
        except UcError as e:
            err = str(e)
        x0 = uc.reg_read(AC.UC_ARM64_REG_X0)
        pc = uc.reg_read(AC.UC_ARM64_REG_PC)
        # 检查哨兵寄存器是否被改动
        touched = [name for name, r in (
            ("x21", AC.UC_ARM64_REG_X21), ("x24", AC.UC_ARM64_REG_X24),
            ("x26", AC.UC_ARM64_REG_X26), ("x28", AC.UC_ARM64_REG_X28))
            if uc.reg_read(r) != 0x5E171A0BCAFEF00D]
        return dict(x0=x0, pc=hex(pc - LOAD_BASE), err=err, pp_touched=touched,
                    pp_after=uc.reg_read(AC.UC_ARM64_REG_X27))


def main():
    ap = argparse.ArgumentParser(description="E20 最小 Object Pool 模型")
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/e20_pool_out")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e20_pool.log"))

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)
    uc, segs = load(elf, LOAD_BASE, log)
    uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)
    uc.mem_map(PARK, 0x1000)
    uc.mem_map(PP_BASE, PP_SIZE)
    uc.mem_map(HEAP, HEAP_SIZE)

    log("E20 —— 最小 Object Pool 模型(PP=x27)")
    log("输入: %s (sha256 %s)" % (args.libapp, sha))
    log("PP: 0x%x..0x%x, 栈 x15=0x%x, 停靠页 0x%x" % (
        PP_BASE, PP_BASE + PP_SIZE, STACK_INIT, PARK))
    log("")

    pp = PP(uc)
    ex = Exec(uc)
    rows = []
    log("=== PP getter 逐值验证 ===")
    for entry, (imm, off, desc) in TARGETS.items():
        if entry == 0x3F1EEC:
            continue  # 带 store,单独处理
        ok_all = True
        for v in VALUES:
            pp.write(imm, off, v)
            r = ex.run(entry, v)
            want = v  # 反汇编直译:add x0,PP+imm; ldr x0,[x0+off]; ret
            ok = (not r["err"]) and r["pc"] == hex(PARK - LOAD_BASE) and r["x0"] == want \
                 and not r["pp_touched"] and r["pp_after"] == PP_BASE
            ok_all &= ok
            rows.append(dict(entry=hex(entry), pp_slot=hex(PP_BASE + imm + off),
                             value=hex(v), want=hex(want), got=hex(r["x0"]),
                             pc=r["pc"], err=r["err"], pp_touched=r["pp_touched"],
                             ok=ok))
            log("  0x%x slot=0x%x val=0x%x -> x0=0x%x  %s%s" % (
                entry, PP_BASE + imm + off, v, r["x0"],
                "PASS" if ok else "FAIL",
                "" if not r["err"] else "  err=%s" % r["err"]))
        log("  0x%x 结论: %s (%d 组)" % (entry, "PASS" if ok_all else "FAIL", len(VALUES)))
        log("")

    # 0x3f1eec: ldr x2,[x27,#0x47f8]; stur w2,[x1,#0xf]; stur w22,[x1,#0xb]; mov x0,x22; ret
    # 需要 x1 指向一个可写 tagged 对象;返回值应为 NULL_REG
    entry = 0x3F1EEC
    imm, off, desc = TARGETS[entry]
    log("=== PP -> 对象字段写入 (0x3f1eec) ===")
    obj_untag = HEAP + 0x8000
    ok_all = True
    for v in VALUES[:8]:
        pp.write(imm, off, v)
        uc.mem_write(obj_untag, b"\x00" * 0x40)
        r = ex.run(entry, v)
        # 用 reg_vals 覆盖 x1 需要改 Exec.run 支持;这里直接重设 x1 不行(在 run 内被覆盖)
        # 因此先跑一次拿到语义,再用专门函数
        log("  (见 e20_pool_field 专项)")
    # 专项:带 x1 覆盖
    def run_field(entry, x1_val):
        ex2 = Exec(uc)
        # 复制 run 但覆盖 x1
        for name, r in REG.items():
            uc.reg_write(r, 0xA000 + int(name[1:]))
        for r in (AC.UC_ARM64_REG_X21, AC.UC_ARM64_REG_X24,
                  AC.UC_ARM64_REG_X26, AC.UC_ARM64_REG_X28):
            uc.reg_write(r, 0x5E171A0BCAFEF00D)
        uc.reg_write(AC.UC_ARM64_REG_X22, 0x22000001)
        uc.reg_write(AC.UC_ARM64_REG_X27, PP_BASE)
        uc.reg_write(AC.UC_ARM64_REG_X15, STACK_INIT)
        uc.reg_write(AC.UC_ARM64_REG_X30, PARK)
        uc.reg_write(AC.UC_ARM64_REG_X1, x1_val)
        err = None
        try:
            uc.emu_start(LOAD_BASE + entry, PARK, count=10000)
        except UcError as e:
            err = str(e)
        # x1 传入的是 tagged(obj_untag+1),stur [x1,#0xf] 实际写 untag+0x10;
        # stur [x1,#0xb] 写 untag+0xc。E19 已确立 tagged+7 == untag+8 的同类偏移陷阱。
        return dict(x0=uc.reg_read(AC.UC_ARM64_REG_X0),
                    pc=hex(uc.reg_read(AC.UC_ARM64_REG_PC) - LOAD_BASE), err=err,
                    field=hex(int.from_bytes(uc.mem_read(obj_untag + 0x10, 4), "little")),
                    null_field=hex(int.from_bytes(uc.mem_read(obj_untag + 0x0C, 4), "little")))

    field_rows = []
    for v in VALUES[:8]:
        pp.write(imm, off, v)
        uc.mem_write(obj_untag, b"\x00" * 0x40)
        r = run_field(entry, obj_untag + 1)
        want_field = hex(v & 0xFFFFFFFF)
        want_null = hex(0x22000001 & 0xFFFFFFFF)
        ok = (not r["err"]) and r["pc"] == hex(PARK - LOAD_BASE) and r["x0"] == 0x22000001 \
             and r["field"] == want_field and r["null_field"] == want_null
        ok_all &= ok
        field_rows.append(dict(value=hex(v), field=r["field"], want=want_field,
                               null_field=r["null_field"], x0=hex(r["x0"]), ok=ok))
        log("  val=0x%x -> [obj+0xf]=%s(want %s) [obj+0xb]=%s x0=0x%x %s" % (
            v, r["field"], want_field, r["null_field"], r["x0"], "PASS" if ok else "FAIL"))
    log("  0x%x 结论: %s (%d 组)" % (entry, "PASS" if ok_all else "FAIL", len(VALUES[:8])))

    total = len(rows) + len(field_rows)
    passed = sum(1 for r in rows if r["ok"]) + sum(1 for r in field_rows if r["ok"])
    verdict = "PASS" if passed == total else "FAIL"
    log("")
    log("=== E20 结论: %s  %d/%d ===" % (verdict, passed, total))
    log("最小 PP 模型(x27=一段可读内存,槽位放 64 位值)足以让真实 Dart AOT")
    log("PP getter 机器码执行并返回正确值;PP->字段写入路径也成立。")
    log("未验证:dispatch(x21) 表、PP 中真实对象布局来源(需快照反序列化)。")

    report = dict(experiment="E20: 最小 Object Pool 模型",
                  time=datetime.datetime.now().isoformat(timespec="seconds"),
                  input=dict(libapp=args.libapp, sha256=sha),
                  pp_base=hex(PP_BASE), verdict=verdict,
                  passed=passed, total=total,
                  getters=rows, field_writes=field_rows)
    with open(os.path.join(args.out, "e20_pool_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(verdict, passed, "/", total)
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
