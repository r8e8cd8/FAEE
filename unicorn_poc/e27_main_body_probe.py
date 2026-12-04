#!/usr/bin/env python3
"""E27 —— 用真实 E25/E26 快照离线驱动 main body,定位第一个卡点。

E24 的 ddg 是纯整数叶子函数,不依赖 PP/dispatch/对象图。main body
(0x7bf780, 803 指令, 30+ bl) 才是真正依赖运行时状态的复杂函数。
本脚本不做真机 truth 对照(设备不在线),而是回答一个更基础的问题:

  把 E25(PP/dispatch/THR 表) 和 E26(PP 一跳对象图) 全部写回同地址后,
  main body 到底能执行到哪一条指令? 第一个失败属于哪一类(取指/读/写)?
  失败地址落在哪个区域(app 段 / 未 dump 的 heap / isolate 结构)?

这样才能把"复杂函数跑不通"从一句结论变成一张精确的缺口清单。

用法:
    py -3.12 unicorn_poc/e27_main_body_probe.py analysis/billd/lib/arm64-v8a/libapp.so \
        --snap unicorn_poc/e26_out --out unicorn_poc/e27_out/e27_report.json
"""
import argparse
import datetime
import json
import os
import struct
import sys

from unicorn import (Uc, UcError, UC_HOOK_CODE, UC_HOOK_MEM_INVALID,
                     UC_ARCH_ARM64, UC_MODE_ARM, UC_MEM_READ_UNMAPPED,
                     UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED,
                     UC_MEM_READ_PROT, UC_MEM_WRITE_PROT, UC_MEM_FETCH_PROT)
from unicorn import arm64_const as AC

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, Logger, PT_LOAD
from e25_snapshot import (CID_BIAS, PARK, STACK, REG, align_page, load_native,
                          map_at, parse_meta)
from e26_graph_replay import parse_meta_e26, parse_objects

PC = AC.UC_ARM64_REG_PC
WRAPPER = 0x6BA69C
BODY = 0x7BF780
BODY_END = 0x7C040C
HEAP_SPAN = 0x100000000


def region_of(addr, meta, gmeta):
    bf = meta.get("bias_flutter")
    if bf and bf <= addr < bf + 0x2000000:
        return "libflutter"
    if meta["bias_app"] <= addr < meta["bias_app"] + 0x1000000:
        return "libapp"
    hb = gmeta["heap_base"]
    if hb <= addr < hb + HEAP_SPAN:
        return "heap"
    if meta["x21_untag"] <= addr < meta["x21_untag"] + 0x20000:
        return "dispatch"
    if meta["x26_untag"] <= addr < meta["x26_untag"] + 0x200:
        return "thr"
    return "unknown"


def main():
    ap = argparse.ArgumentParser(description="E27 main body 离线驱动卡点探测")
    ap.add_argument("libapp")
    ap.add_argument("--libflutter", default="")
    ap.add_argument("--snap", default="unicorn_poc/e26_out")
    ap.add_argument("--out", default="unicorn_poc/e27_out/e27_report.json")
    ap.add_argument("--max-insns", type=int, default=4000)
    ap.add_argument("--start", choices=("body", "wrapper"), default="body")
    ap.add_argument("--heap-span", type=int, default=0,
                    help="堆映射长度；0=用 e26 max_end，非 0=为 Dart 分配游标预留增长空间")
    ap.add_argument("--debug", action="store_true", help="打印关键 PC/寄存器调试行")
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    log = Logger(os.path.join(os.path.dirname(args.out), "e27_probe.log"))

    meta = parse_meta(os.path.join(args.snap, "e25_meta.txt"))
    gmeta = parse_meta_e26(os.path.join(args.snap, "e26_meta.txt"))
    pp = open(os.path.join(args.snap, "e25_pp.bin"), "rb").read()
    disp = open(os.path.join(args.snap, "e25_dispatch.bin"), "rb").read()
    thr = open(os.path.join(args.snap, "e25_thr.bin"), "rb").read()
    native_path = os.path.join(args.snap, "e25_native.bin")
    native = open(native_path, "rb").read() if os.path.exists(native_path) else None
    native2_path = os.path.join(args.snap, "e25_native2.bin")
    native2 = open(native2_path, "rb").read() if os.path.exists(native2_path) else None
    native3_path = os.path.join(args.snap, "e25_native3.bin")
    native3 = open(native3_path, "rb").read() if os.path.exists(native3_path) else None
    records, order, _, _ = parse_objects(
        os.path.join(args.snap, "e26_objects.bin"))
    data = open(args.libapp, "rb").read()
    elf = Elf64(data)
    bias = meta["bias_app"]

    start = BODY if args.start == "body" else WRAPPER
    log("E27 —— main body 离线驱动卡点探测 (start=0x%x)" % start)
    log("bias_app=0x%x PP=0x%x DISP=0x%x THR=0x%x" % (
        bias, meta["x27_untag"], meta["x21_untag"], meta["x26_untag"]))

    uc, segs = load_native(elf, bias, log)
    if args.libflutter and meta.get("bias_flutter"):
        fdata = open(args.libflutter, "rb").read()
        load_native(Elf64(fdata), meta["bias_flutter"], log, uc=uc)
        log("  同地址加载 libflutter.so @0x%x" % meta["bias_flutter"])
        if args.debug:
            probe = meta["bias_flutter"] + 0x8D98C4
            try:
                log("  DEBUG flutter 0x%x bytes=%s" % (probe, uc.mem_read(probe, 4).hex()))
            except UcError as e:
                log("  DEBUG flutter 0x%x unmapped: %s" % (probe, e))
    map_at(uc, align_page(STACK) - 0x10000, 0x20000, log, "STACK")
    map_at(uc, align_page(PARK), 0x1000, log, "PARK")
    hb = gmeta["heap_base"]
    heap_span = args.heap_span or (gmeta["max_end"] - hb)
    map_at(uc, hb, heap_span, log, "HEAP")
    map_at(uc, meta["x21_untag"], len(disp), log, "DISPATCH")
    map_at(uc, meta["x26_untag"], len(thr), log, "THR")
    uc.mem_write(meta["x27_untag"], pp)
    uc.mem_write(meta["x21_untag"], disp)
    uc.mem_write(meta["x26_untag"], thr)
    if native is not None and meta["native_base"] and meta["thr670_untag"]:
        # Unicorn 不模拟 ARM64 top-byte-ignore:真机 native 指针带 0xb4 高字节。
        # 同一段 dump 同时映射到 untag 地址与 0xb4 tagged 别名,代码用哪种地址都能读到。
        raw_base = meta["native_base"] | 0xB400000000000000
        map_at(uc, meta["native_base"], len(native), log, "NATIVE")
        uc.mem_write(meta["native_base"], native)
        map_at(uc, raw_base, len(native), log, "NATIVE_TAG")
        uc.mem_write(raw_base, native)
    if native2 is not None and meta["class_base"] and meta["cls670_untag"]:
        raw_base = meta["class_base"] | 0xB400000000000000
        map_at(uc, meta["class_base"], len(native2), log, "CLASS")
        uc.mem_write(meta["class_base"], native2)
        map_at(uc, raw_base, len(native2), log, "CLASS_TAG")
        uc.mem_write(raw_base, native2)
    if native3 is not None and meta["native3_base"] and meta["thr78_untag"]:
        raw_base = meta["native3_base"] | 0xB400000000000000
        map_at(uc, meta["native3_base"], len(native3), log, "THR78")
        uc.mem_write(meta["native3_base"], native3)
        map_at(uc, raw_base, len(native3), log, "THR78_TAG")
        uc.mem_write(raw_base, native3)
    for rec in order:
        uc.mem_write(rec["addr"], rec["data"])

    # --- 现场:完全按 E25/E26 已验证的调用约定 ---
    for name, r in REG.items():
        uc.reg_write(r, 0xA000 + int(name[1:]))
    # 真机 SIGTRAP 现场的全部通用寄存器
    for i, val in meta.get("full_regs", {}).items():
        uc.reg_write(REG["x%d" % i], val)
    # x28 在 ddg 入口带 bit31 标记;main body 用它做压缩指针高 32 位时应为 heap_base>>32
    uc.reg_write(REG["x28"], hb >> 32)
    uc.mem_write(meta["x26_untag"] + 0x48, struct.pack("<Q", 0))  # 快路径
    uc.reg_write(REG["x27"], meta["x27_untag"])
    uc.reg_write(REG["x21"], meta["x21_untag"])
    uc.reg_write(REG["x26"], meta["x26_untag"])
    uc.reg_write(REG["x22"], hb | 1)                 # NULL sentinel
    uc.reg_write(REG["x15"], STACK)
    uc.reg_write(REG["x30"], PARK)
    uc.mem_write(STACK, b"\x00" * 0x1000)

    trace = []
    mem_events = []
    first_error = {"kind": None}

    def on_code(uc_, addr, size, user):
        va = addr - bias
        if args.debug and va in (0x7B8380, 0x7B8384, 0x7B8388):
            log("DEBUG va=0x%x x0=0x%x x2=0x%x x28=0x%x x30=0x%x" % (
                va, uc_.reg_read(REG["x0"]), uc_.reg_read(REG["x2"]),
                uc_.reg_read(REG["x28"]), uc_.reg_read(REG["x30"])))
        if args.debug and va == 0x223FA0:
            t = uc_.reg_read(REG["x30"])
            try:
                b = uc_.mem_read(t, 4).hex()
            except UcError as e:
                b = "unmapped:%s" % e
            log("DEBUG blr target=0x%x bytes=%s" % (t, b))
        if len(trace) < args.max_insns:
            trace.append(addr)
        if len(trace) >= args.max_insns:
            try:
                uc_.emu_stop()
            except Exception:
                pass

    def on_mem_invalid(uc_, access, addr, size, value, user):
        # Unicorn 2.x 的 access 是精确枚举值,不是位掩码
        kind = {
            UC_MEM_READ_UNMAPPED: "READ_UNMAPPED",
            UC_MEM_WRITE_UNMAPPED: "WRITE_UNMAPPED",
            UC_MEM_FETCH_UNMAPPED: "FETCH_UNMAPPED",
            UC_MEM_READ_PROT: "READ_PROT",
            UC_MEM_WRITE_PROT: "WRITE_PROT",
            UC_MEM_FETCH_PROT: "FETCH_PROT",
        }.get(access, str(access))
        pc_ = trace[-1] if trace else 0
        ev = dict(kind=kind, access=access,
                  addr=addr, size=size, pc=pc_,
                  region=region_of(addr, meta, gmeta),
                  pc_region=region_of(pc_, meta, gmeta))
        mem_events.append(ev)
        if first_error["kind"] is None:
            first_error.update(ev)
        return False  # 让 Unicorn 抛出 UcError 并停下

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_INVALID, on_mem_invalid)

    err = None
    try:
        uc.emu_start(bias + start, PARK, count=args.max_insns)
    except UcError as e:
        err = str(e)

    pc_end = uc.reg_read(PC)
    last_pc = trace[-1] if trace else None
    log("")
    log("=== 结果 ===")
    log("已执行指令数=%d, 末条 PC=0x%x, 结束 PC=0x%x" % (
        len(trace), last_pc or 0, pc_end))
    log("UcError=%s" % err)
    log("首个内存事件=%s" % json.dumps(first_error, ensure_ascii=False) if first_error["kind"] else "无")

    # 末条指令相对 body 的偏移与反汇编
    dis = None
    if last_pc is not None:
        try:
            from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
            md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
            va = last_pc - bias
            off = None
            for seg in elf.seg_by_type(PT_LOAD):
                if seg["vaddr"] <= va < seg["vaddr"] + seg["filesz"]:
                    off = seg["offset"] + va - seg["vaddr"]
                    break
            if off is not None:
                ins = list(md.disasm(data[off:off + 8], va))
                if ins:
                    dis = "%s %s" % (ins[0].mnemonic, ins[0].op_str)
        except Exception as e:
            dis = "disasm failed: %s" % e
    log("末条指令=%s" % dis)

    report = dict(
        experiment="E27: 真实快照离线驱动 main body 卡点探测",
        time=datetime.datetime.now().isoformat(timespec="seconds"),
        verdict="PROBED",
        setup=dict(start=hex(start), max_insns=args.max_insns,
                   snap_dir=args.snap, objects_dumped=len(order),
                   heap_span=hex(heap_span)),
        execution=dict(insns=len(trace), last_pc=hex(last_pc) if last_pc else None,
                       end_pc=hex(pc_end), last_insn=dis, uc_error=err,
                       trace=[hex(x) for x in trace]),
        first_error=first_error if first_error["kind"] else None,
        mem_events=mem_events[:12],
        limits=[
            "本脚本只定位执行卡点,未做 main body 真机 truth 对照",
            "E26 对象图按 dump 时的 max_end 映射;--heap-span 只预留零页,不伪造对象内容",
            "THR 0x800 来自真机 dump,但 THR 指向的 isolate/heap 结构不在本快照内",
        ])
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("PROBED insns=%d last_pc=%s err=%s first_err=%s" % (
        len(trace), hex(last_pc) if last_pc else None, err,
        first_error.get("kind")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
