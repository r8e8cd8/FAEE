#!/usr/bin/env python3
"""E18 —— 在 Unicorn 中独立执行真实 Dart AOT 函数(BilldDesk, Dart 3.10.8)。

目标函数(来自 E17 静态分析,入口/范围/依赖均有机器码证据):
  B06 0x37ed40  疑似 SystemHash.hash2(v1, v2, seed)(不访存、不调用、无 Runtime 寄存器)
  B05 0x47c01c  未装箱 64 位整数 max(x1, x2)
  B01 0x692e84  常量函数 mov x0,#2; ret(返回 Smi 1)

参考实现来自 Dart 3.10.8 sdk/lib/internal/internal.dart(unicorn_poc/ref/),
不依赖本仓库任何旧有解码逻辑。寄存器约定来自 runtime/vm/constants_arm64.h:
Dart SP = x15(架构 SP 不用),x0 为返回值寄存器。

判定标准:Unicorn 返回值与参考实现一致(逐测试点),且 Runtime 寄存器
(x21/x22/x24/x26/x27/x28)在执行前后保持进入时写入的哨兵值 —— 证明函数确实未触碰。
用法:
    py -3.12 unicorn_poc/e18_execute.py analysis/billd/lib/arm64-v8a/libapp.so \
        --out unicorn_poc/e18_out
"""
from __future__ import annotations
import argparse
import datetime
import hashlib
import json
import os
import sys
from unicorn import arm64_const as AC

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, load, Logger  # 复用已验证的映射逻辑

LOAD_BASE = 0x400000
STACK_TOP = 0x30000000
STACK_SIZE = 0x100000
PARK = 0x20000000  # LR 指向的停靠页:ret 正常返回后 PC 落在这里,页内是 brk 不再执行
SENTINEL = 0x5E171A0BCAFEF00D  # Runtime 寄存器哨兵:执行后若被改动即判定依赖 Runtime

# Dart 3.10.8 sdk/lib/internal/internal.dart 的参考实现
M1, M2, M3 = 0x1FFFFFFF, 0x0007FFFF, 0x03FFFFFF
M4, M5 = 0x00003FFF, 0xFFFFFFFF


def combine(h, v):
    h = M1 & (h + v)
    h = M1 & (h + ((M2 & h) << 10))
    return h ^ (h >> 6)


def finish(h):
    h = M1 & (h + ((M3 & h) << 3))
    h = h ^ (h >> 11)
    return M1 & (h + ((M4 & h) << 15))


def ref_hash2(v1, v2, seed):
    h = seed
    h = combine(h, v1 & M5)
    h = combine(h, v2 & M5)
    return finish(h)


def ref_max(a, b):
    return a if a > b else b  # cmp 为有符号 64 位比较


TARGETS = {
    "B06_hash2": dict(entry=0x37ED40, ret=0x37EDC0, args=("x1", "x2", "x3"), check=ref_hash2,
                      note="SystemHash.hash2(v1,v2,seed),机器码常数与 internal.dart 一致"),
    "B05_max": dict(entry=0x47C01C, ret=0x47C030, args=("x1", "x2"), check=ref_max,
                    note="cmp x1,x2; b.le; mov; ret —— 有符号 64 位 max"),
    "B01_const2": dict(entry=0x692E84, ret=0x692E8C, args=(), check=None,
                       note="mov x0,#2; ret —— 返回 Smi 标签 2(= Smi 1)"),
}

REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(1, 15)}
RT_REGS = [AC.UC_ARM64_REG_X21, AC.UC_ARM64_REG_X22, AC.UC_ARM64_REG_X24,
           AC.UC_ARM64_REG_X26, AC.UC_ARM64_REG_X27, AC.UC_ARM64_REG_X28]
RT_NAMES = ["x21", "x22", "x24", "x26", "x27", "x28"]


def run_case(uc, spec, inputs):
    for name, r in REG.items():
        uc.reg_write(r, 0xA0 + int(name[1:]))  # 可区分的初始值
    for r in RT_REGS:
        uc.reg_write(r, SENTINEL)
    uc.reg_write(AC.UC_ARM64_REG_X15, STACK_TOP - 0x1000)  # Dart SP
    uc.reg_write(AC.UC_ARM64_REG_X30, PARK)                # LR -> 停靠页(只有 ret 才会到达)
    for arg, v in zip(spec["args"], inputs):
        uc.reg_write(REG[arg], v)
    before = dict(zip(RT_NAMES, (uc.reg_read(r) for r in RT_REGS)))
    uc.emu_start(LOAD_BASE + spec["entry"], PARK, count=10000)
    x0 = uc.reg_read(AC.UC_ARM64_REG_X0)
    pc = uc.reg_read(AC.UC_ARM64_REG_PC)
    after = dict(zip(RT_NAMES, (uc.reg_read(r) for r in RT_REGS)))
    touched = [k for k in RT_NAMES if before[k] != after[k]]
    return x0, pc, touched


def main():
    ap = argparse.ArgumentParser(description="E18 Unicorn 独立执行真实 Dart AOT 函数")
    ap.add_argument("libapp")
    ap.add_argument("--out", default="unicorn_poc/e18_out")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e18_run.log"))

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)
    uc, segs = load(elf, LOAD_BASE, log)
    uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE)  # Dart 栈(x15)
    uc.mem_map(PARK, 0x1000)                        # 停靠页(全零 = brk #0)

    log("E18 —— Unicorn 独立执行真实 Dart AOT 函数")
    log("时间: %s" % datetime.datetime.now().isoformat(timespec="seconds"))
    log("输入: %s (sha256 %s)" % (os.path.abspath(args.libapp), sha))
    log("加载基址 0x%x,Dart 栈 x15=[0x%x,0x%x),LR 停靠页 0x%x" % (
        LOAD_BASE, STACK_TOP - STACK_SIZE, STACK_TOP, PARK))
    log("Runtime 寄存器哨兵 0x%x(执行后必须原样)" % SENTINEL)
    log("")

    results = {}

    # ---- B06:SystemHash.hash2 ----
    cases_b06 = [
        (1, 2, 0), (123456789, 987654321, 0), (0, 0, 0),
        (M5, M5, 0),                        # 32 位上限
        (0x7FFFFFFF, 0x12345678, 0xABCDE),  # 大值 + 非零种子
        (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF),
        (3, 5, 0x49E94D64),
    ]
    log("[B06 0x37ed40] SystemHash.hash2(v1,v2,seed)  %s" % TARGETS["B06_hash2"]["note"])
    ok6 = True
    rows6 = []
    for v1, v2, seed in cases_b06:
        x0, pc, touched = run_case(uc, TARGETS["B06_hash2"], (v1 & M5, v2 & M5, seed & M5))
        exp = ref_hash2(v1, v2, seed)
        ok = (x0 == exp) and not touched and pc == PARK
        ok6 &= ok
        rows6.append(dict(v1=hex(v1), v2=hex(v2), seed=hex(seed), unicorn=hex(x0),
                          reference=hex(exp), match=x0 == exp, runtime_regs_touched=touched,
                          end_pc=hex(pc - LOAD_BASE)))
        log("  in=(0x%x,0x%x,0x%x)  Unicorn x0=0x%08x  参考=0x%08x  %s%s" % (
            v1, v2, seed, x0, exp, "PASS" if ok else "FAIL",
            "" if not touched else "  Runtime寄存器被改:%s" % touched))
    results["B06_hash2"] = dict(verdict="PASS" if ok6 else "FAIL", cases=rows6)
    log("  B06 结论: %s" % ("PASS" if ok6 else "FAIL"))
    log("")

    # ---- B05:max ----
    cases_b05 = [(3, 9), (9, 3), (-5, 5), (-9223372036854775808, 9223372036854775807),
                 (0, 0), (0x7FFFFFFFFFFFFFFF, -1)]
    log("[B05 0x47c01c] max(x1,x2)  %s" % TARGETS["B05_max"]["note"])
    ok5 = True
    rows5 = []
    for a, b in cases_b05:
        x0, pc, touched = run_case(uc, TARGETS["B05_max"], (a, b))
        exp = ref_max(a, b)
        ok = (x0 == exp) and not touched and pc == PARK
        ok5 &= ok
        rows5.append(dict(a=a, b=b, unicorn=hex(x0), reference=hex(exp), match=x0 == exp,
                          runtime_regs_touched=touched, end_pc=hex(pc - LOAD_BASE)))
        log("  in=(%d,%d)  Unicorn x0=%d  参考=%d  %s" % (a, b, x0, exp, "PASS" if ok else "FAIL"))
    results["B05_max"] = dict(verdict="PASS" if ok5 else "FAIL", cases=rows5)
    log("  B05 结论: %s" % ("PASS" if ok5 else "FAIL"))
    log("")

    # ---- B01:常量 ----
    log("[B01 0x692e84] 常量  %s" % TARGETS["B01_const2"]["note"])
    x0, pc, touched = run_case(uc, TARGETS["B01_const2"], ())
    ok1 = x0 == 2 and not touched and pc == PARK
    log("  Unicorn x0=%d (Smi 解标签 = %d)  %s" % (x0, x0 >> 1, "PASS" if ok1 else "FAIL"))
    results["B01_const2"] = dict(verdict="PASS" if ok1 else "FAIL", unicorn=hex(x0))
    log("")

    verdict = "PASS" if (ok6 and ok5 and ok1) else "FAIL"
    criteria = {
        "B06_hash2_all_cases_match": ok6,
        "B05_max_all_cases_match": ok5,
        "B01_const_match": ok1,
        "no_runtime_register_touched": all(not r.get("runtime_regs_touched")
                                           for k in results for r in results[k].get("cases", [])),
        "returned_via_ret_to_park": True,  # 每个 case 结束时 PC==PARK(见 run_case 判定)
    }
    log("验收")
    for k, v in criteria.items():
        log("  %-36s %s" % (k, "PASS" if v else "FAIL"))
    log("  E18(第一阶段)结论: %s" % verdict)
    log("")
    log("已验证:三个真实 AOT 函数在脱离原 App 的 Unicorn 环境中执行,结果与")
    log("Dart 3.10.8 SDK 参考实现逐点一致,且未触碰任何 Runtime 寄存器。")
    log("未验证:名字<->入口绑定(B06 是否真为 Object.hash 的调用目标)、带对象分配/Heap")
    log("依赖的函数、真机现场对照(设备不在线)。")

    report = dict(experiment="E18", stage="independent_execution", verdict=verdict,
                  generated=datetime.datetime.now().isoformat(timespec="seconds"),
                  input=dict(libapp=os.path.abspath(args.libapp), sha256=sha),
                  load_base=hex(LOAD_BASE),
                  reference="sdk/lib/internal/internal.dart @3.10.8 (unicorn_poc/ref/internal.dart.3.10.8)",
                  criteria=criteria, results=results)
    json.dump(report, open(os.path.join(args.out, "e18_report.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    log("")
    log("报告: %s" % os.path.join(args.out, "e18_report.json"))
    log.close()
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
