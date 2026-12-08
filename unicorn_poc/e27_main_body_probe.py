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
from __future__ import annotations
import argparse
import datetime
import json
import os
import struct
import sys

from unicorn import (Uc, UcError, UC_HOOK_CODE, UC_HOOK_MEM_INVALID,
                     UC_ARCH_ARM64, UC_MODE_ARM, UC_MEM_READ_UNMAPPED,
                     UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED,
                     UC_MEM_READ_PROT, UC_MEM_WRITE_PROT, UC_MEM_FETCH_PROT,
                     UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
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
    tp = meta.get("tls_page")
    tl = meta.get("tls_len") or 0
    if tp and tp <= addr < tp + tl:
        return "tls"
    return "unknown"


def write_snapshot_region(uc, base, blob, log, label):
    """写入快照窗口;能映射则映射,已映射则逐页覆盖,避免重复页导致失败。"""
    if not blob or base is None:
        return
    written = 0
    for off in range(0, len(blob), 0x1000):
        addr = base + off
        chunk = blob[off:off + 0x1000]
        try:
            uc.mem_read(addr, 1)
        except UcError:
            try:
                uc.mem_map(align_page(addr), 0x1000,
                           UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
                log("  映射 %-16s page=0x%x" % (label, align_page(addr)))
            except UcError:
                pass
        try:
            uc.mem_write(addr, chunk)
            written += len(chunk)
        except UcError:
            pass
    log("  写入 %-16s @0x%x (%d/%d bytes)" % (
        label, base, written, len(blob)))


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
    ap.add_argument("--inject-fork", action="store_true",
                    help="E34 探测性诊断:在 0x8D9CDC 注入真机观测到的 [x0+8]/[x8+0x37] 值。"
                         "注意这是探测,不是真机快照,不得作为验收证据")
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
    tls_path = os.path.join(args.snap, "e25_tls.bin")
    tls = open(tls_path, "rb").read() if os.path.exists(tls_path) else None
    flutter_rw1_path = os.path.join(args.snap, "e25_flutter_rw1.bin")
    flutter_rw1 = open(flutter_rw1_path, "rb").read() if os.path.exists(flutter_rw1_path) else None
    flutter_rw2_path = os.path.join(args.snap, "e25_flutter_rw2.bin")
    flutter_rw2 = open(flutter_rw2_path, "rb").read() if os.path.exists(flutter_rw2_path) else None
    fg6620_path = os.path.join(args.snap, "e25_flutter_g6620.bin")
    fg6620 = open(fg6620_path, "rb").read() if os.path.exists(fg6620_path) else None
    iso20_path = os.path.join(args.snap, "e25_iso20.bin")
    iso20 = open(iso20_path, "rb").read() if os.path.exists(iso20_path) else None
    rwptr_blobs = []
    for i, (base, length) in enumerate(meta.get("rwptrs", [])):
        path = os.path.join(args.snap, "e25_rwptr%02d.bin" % i)
        if os.path.exists(path):
            rwptr_blobs.append((base, open(path, "rb").read()))
    records, order, _, _ = parse_objects(
        os.path.join(args.snap, "e26_objects.bin"))
    data = open(args.libapp, "rb").read()
    elf = Elf64(data)
    bias = meta["bias_app"]

    start = BODY if args.start == "body" else WRAPPER
    log("E27 —— main body 离线驱动卡点探测 (start=0x%x)" % start)
    log("bias_app=0x%x PP=0x%x DISP=0x%x THR=0x%x" % (
        bias, meta["x27_untag"], meta["x21_untag"], meta["x26_untag"]))

    uc, segs = load_native(elf, bias, log, label="libapp.so")
    if args.libflutter and meta.get("bias_flutter"):
        fdata = open(args.libflutter, "rb").read()
        load_native(Elf64(fdata), meta["bias_flutter"], log, uc=uc, label="libflutter.so")
        # 用真机运行时 RW 段覆盖 ELF 静态映射:VM 初始化过的全局量不能靠 .bss 零页伪造。
        for label, blob, vaddr in (
                ("FLUTTER_RW1", flutter_rw1, meta.get("flutter_rw1_vaddr")),
                ("FLUTTER_RW2", flutter_rw2, meta.get("flutter_rw2_vaddr"))):
            if blob and vaddr is not None:
                uc.mem_write(meta["bias_flutter"] + vaddr, blob)
                log("  覆盖 %-12s @0x%x (%d bytes)" % (
                    label, meta["bias_flutter"] + vaddr, len(blob)))
        if fg6620 is not None and meta.get("flutter_g6620_base"):
            gb = meta["flutter_g6620_base"]
            raw_gb = gb | 0xB400000000000000
            map_at(uc, gb, len(fg6620), log, "FLUTTER_G6620")
            uc.mem_write(gb, fg6620)
            map_at(uc, raw_gb, len(fg6620), log, "FLUTTER_G6620_TAG")
            uc.mem_write(raw_gb, fg6620)
        if iso20 is not None and meta.get("iso20_base"):
            ib = meta["iso20_base"]
            raw_ib = ib | 0xB400000000000000
            map_at(uc, ib, len(iso20), log, "ISO20")
            uc.mem_write(ib, iso20)
            map_at(uc, raw_ib, len(iso20), log, "ISO20_TAG")
            uc.mem_write(raw_ib, iso20)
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
    if tls is not None and meta["tls_base"]:
        # libflutter 的 Dart_Thread::Current() 通过 mrs TPIDR_EL0 读本线程 TLS;
        # 回放必须同时设置系统寄存器和 TLS 页内容。
        tls_page = meta["tls_page"] or align_page(meta["tls_base"])
        map_at(uc, tls_page, len(tls), log, "TLS")
        uc.mem_write(tls_page, tls)
        uc.reg_write(AC.UC_ARM64_REG_TPIDR_EL0, meta["tls_base"])
    # RW 段里的 tagged native 指针闭包最后写入:逐页映射,避免与已显式映射的
    # NATIVE/CLASS/THR78 区域冲突。
    for i, (base, blob) in enumerate(rwptr_blobs):
        write_snapshot_region(uc, base, blob, log, "RWPTR%d" % i)
        write_snapshot_region(uc, base | 0xB400000000000000, blob,
                              log, "RWPTR%d_TAG" % i)
    for rec in order:
        uc.mem_write(rec["addr"], rec["data"])

    # --- 现场:完全按 E25/E26 已验证的调用约定 ---
    for name, r in REG.items():
        uc.reg_write(r, 0xA000 + int(name[1:]))
    # 真机 SIGTRAP 现场的全部通用寄存器
    for i, val in meta.get("full_regs", {}).items():
        uc.reg_write(REG["x%d" % i], val)
    # E33: main body 真机现场 full_x28=0x80000000|(heap_base>>32),高位标记参与
    # 压缩指针重建;旧快照用 hb>>32 只是 ddg 入口的兼容路径。优先用真机值。
    uc.reg_write(REG["x28"], meta.get("full_regs", {}).get(28, hb >> 32))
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
    prev_regs = {}

    def on_code(uc_, addr, size, user):
        va = addr - bias
        if args.debug:
            for n in ("x0", "x1", "x8", "x9"):
                cur = uc_.reg_read(REG[n])
                old = prev_regs.get(n)
                if old is not None and old != 0 and cur == 0:
                    log("DEBUG zero %s prev_pc=0x%x cur_pc=0x%x old=0x%x" % (
                        n, prev_regs.get("pc", 0), addr, old))
                prev_regs[n] = cur
            prev_regs["pc"] = addr
        if args.debug and va in (0x7B8380, 0x7B8384, 0x7B8388):
            log("DEBUG va=0x%x x0=0x%x x2=0x%x x28=0x%x x30=0x%x" % (
                va, uc_.reg_read(REG["x0"]), uc_.reg_read(REG["x2"]),
                uc_.reg_read(REG["x28"]), uc_.reg_read(REG["x30"])))
        if args.debug and meta.get("bias_flutter") and addr == meta["bias_flutter"] + 0x8D9CEC:
            log("DEBUG trap_pc regs " + " ".join(
                "%s=0x%x" % (n, uc_.reg_read(REG[n]))
                for n in ("x0", "x1", "x8", "x9", "x19", "x20", "x25", "x28")))
        if args.debug and va == 0x223FA0:
            t = uc_.reg_read(REG["x30"])
            try:
                b = uc_.mem_read(t, 4).hex()
            except UcError as e:
                b = "unmapped:%s" % e
            log("DEBUG blr target=0x%x bytes=%s" % (t, b))
        # E34 探测性注入:真机卡点现场 trap_meta.txt: x1=0x7d00390441,
        # 相对 heap_base=0x7d00000000 偏移 0x390441;0x8d9cd0 的 ldur x1,[x8,#0x37]
        # 在回放读到 null(日志 DEBUG zero x1 old=0x7b00008081)。这里在关键 PC
        # 命中时把真机观测值写回,纯粹用于定位"补上后下一个缺口在哪",非真机快照。
        if args.inject_fork and meta.get("bias_flutter"):
            bf = meta["bias_flutter"]
            hb = gmeta["heap_base"]
            if addr == bf + 0x8D9CD0:   # ldur x1,[x8,#0x37]
                x8 = uc_.reg_read(REG["x8"])
                if x8:
                    uc_.mem_write(x8 + 0x37, struct.pack("<Q", (hb + 0x390441) | 1))
                    log("INJECT 0x8D9CD0 [x8+0x37] @0x%x = 0x%x" % (
                        x8 + 0x37, (hb + 0x390441) | 1))
            if addr == bf + 0x8D9CDC:   # ldr x9,[x0,#8]
                x0 = uc_.reg_read(REG["x0"])
                if x0:
                    uc_.mem_write(x0 + 8, struct.pack("<Q", hb + 0x390441))
                    log("INJECT 0x8D9CDC [x0+8] @0x%x = 0x%x" % (
                        x0 + 8, hb + 0x390441))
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
        try:
            ev["regs"] = {n: hex(uc_.reg_read(REG[n]))
                          for n in ("x0", "x1", "x8", "x9", "x19", "x20", "x25", "x28")}
        except Exception:
            pass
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
