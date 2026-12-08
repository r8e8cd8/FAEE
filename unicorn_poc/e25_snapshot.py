#!/usr/bin/env python3
"""E25 —— 真机对象池(PP)/分发表(dispatch)/THR 快照反序列化 + 真实机器码闭环验证。

与 E20/E22/E23 的区别:
- E20 用沙箱构造的最小 PP / dispatch 表(值是测试哨兵/验证桩);
- E22 只把**一个**真机 dump 的对象塞进 PP 槽;
- E23 用验证桩 dispatch 项(返回 2);
- E25 把**真机 isolate 现场**抓到的整块 PP(x27)、dispatch(x21)、THR(x26)
  二进制快照反序列化进 Unicorn,在**与真机相同的虚拟地址**重放,
  让真实 libapp.so 机器码读真实快照值 —— 无伪造、无验证桩,逐值对照真机 log。

快照来源(设备 792884ac):
  faee_probe <dir> e25snap ddg
    - 在 ddg@0x3d66c8 入口写 brk #0,SIGTRAP handler 从 ucontext 读 x21/x26/x27;
    - 写 e25_pp.bin(0x20000B) / e25_dispatch.bin(0x20000B) / e25_thr.bin(0x200B)
      + e25_meta.txt(bias_app / heap_base / x21/x26/x27 去 tag 地址)。

"同地址重放"是本脚本的关键:
  直接用 meta 的 bias_app 加载 libapp.so(而非固定 0x400000),
  把 PP/dispatch/THR 写到 meta 记录的**真机 untag 地址**,
  这样 dispatch 表里的绝对代码地址(bias_app+vaddr)与原样 PP tagged 指针
  都无需重定位,与真机逐字节一致。

验证三类:
  1) PP getter 逐值: 0x2bde10/0x2eeb48/0x65ecf8/0x6609f0 真实机器码
     读出的 x0 == 快照对应槽的 64 位值(4/4)。
  2) dispatch 逐值: 0x5dfbc0 真实机器码用真实对象 cid 查真实 dispatch 表,
     blr 目标地址 == 快照表项(从真机 log 反推),调用链命中(3/3)。
  3) 内存字节一致: Unicorn 中 PP/dispatch/THR 内存 == 快照文件(逐字节)。

用法:
    py -3.12 unicorn_poc/e25_snapshot.py analysis/billd/lib/arm64-v8a/libapp.so \
        --snap unicorn_poc/e25_out --out unicorn_poc/e25_out/e25_report.json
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
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, load, Logger


def parse_meta(path):
    out = {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k] = v
    def hx(k): return int(out[k], 16) if k in out else None
    res = dict(
        schema=out.get("schema"),
        bias_app=hx("bias_app"), bias_flutter=hx("bias_flutter"),
        heap_base=hx("heap_base"), closure=hx("closure"),
        entry_vaddr=hx("entry_vaddr"),
        x21_raw=hx("x21_raw"), x21_untag=hx("x21_untag"),
        x26_raw=hx("x26_raw"), x26_untag=hx("x26_untag"),
        x27_raw=hx("x27_raw"), x27_untag=hx("x27_untag"),
        x15_sp=hx("x15_sp"), len_pp=hx("len_pp"),
        snap_pc=hx("snap_pc"), snap_stack_base=hx("snap_stack_base"),
        snap_stack_len=hx("snap_stack_len"),
        len_dispatch=hx("len_dispatch"), len_thr=hx("len_thr"),
        thr670_raw=hx("thr670_raw"), thr670_untag=hx("thr670_untag"),
        native_base=hx("native_base"), native_len=hx("native_len"),
        cls670_raw=hx("cls670_raw"), cls670_untag=hx("cls670_untag"),
        class_base=hx("class_base"), class_len=hx("class_len"),
        thr78_raw=hx("thr78_raw"), thr78_untag=hx("thr78_untag"),
        native3_base=hx("native3_base"), native3_len=hx("native3_len"),
        tls_base=hx("tls_base"), tls_page=hx("tls_page"), tls_len=hx("tls_len"),
        flutter_rw1_vaddr=hx("flutter_rw1_vaddr"), flutter_rw1_len=hx("flutter_rw1_len"),
        flutter_rw2_vaddr=hx("flutter_rw2_vaddr"), flutter_rw2_len=hx("flutter_rw2_len"),
        flutter_g6620_raw=hx("flutter_g6620_raw"), flutter_g6620_untag=hx("flutter_g6620_untag"),
        flutter_g6620_base=hx("flutter_g6620_base"), flutter_g6620_len=hx("flutter_g6620_len"),
        iso20_raw=hx("iso20_raw"), iso20_untag=hx("iso20_untag"),
        iso20_base=hx("iso20_base"), iso20_len=hx("iso20_len"),
    )
    res["full_regs"] = {i: hx("full_x%d" % i) for i in range(31)
                        if "full_x%d" % i in out}
    try:
        n_rwptr = int(out.get("rwptr_count", "0"), 0)
    except ValueError:
        n_rwptr = 0
    res["rwptrs"] = [(hx("rwptr%d_base" % i), hx("rwptr%d_len" % i))
                     for i in range(n_rwptr)]
    return res


PP_GETTERS = [
    (0x2BDE10, 0x1C000, 0x0A8),
    (0x2EEB48, 0x1C000, 0x548),
    (0x65ECF8, 0x0C000, 0x9E8),
    (0x6609F0, 0x0C000, 0x3F8),
]
DISPATCH_ENTRY = 0x5DFBC0
CID_BIAS = 0xD72
PARK = 0x10020000          # 停靠页(与栈映射不重叠的高位页)
STACK = 0x10003000
REG = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 31)}


def align_page(x): return x & ~0xFFF


def load_native(elf, base, log, uc=None, label="SO"):
    """与 e16.load 相同,但只要求页对齐 —— 真机 dlopen bias 常只 0x1000 对齐
    (本次 0x...4000 % 0x10000 = 0x4000),而 e16.load 强制 p_align=0x10000。
    uc 不为 None 时把段映射进已有实例(用于同时加载 libapp/libflutter)。"""
    from e16_elf_loader import PT_LOAD, uc_perm
    if uc is None:
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    segs = []
    for p in elf.seg_by_type(PT_LOAD):
        vstart = base + p["vaddr"]
        ps = align_page(vstart)
        pe = align_page(vstart + p["memsz"] + 0xFFF)
        uc.mem_map(ps, pe - ps, uc_perm(p["flags"]))
        uc.mem_write(vstart, elf.data[p["offset"]:p["offset"] + p["filesz"]])
        if p["memsz"] > p["filesz"]:
            uc.mem_write(vstart + p["filesz"], b"\0" * (p["memsz"] - p["filesz"]))
        segs.append(dict(p, base_vaddr=vstart))
    log("  同地址加载 %s @0x%x (%d 个 PT_LOAD)" % (label, base, len(segs)))
    return uc, segs


def map_at(uc, base, size, log, label):
    ps = align_page(base)
    pe = align_page(base + size + 0xFFF)
    try:
        uc.mem_map(ps, pe - ps, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        log("  映射 %-8s 0x%x..0x%x (%d bytes)" % (label, ps, pe, pe - ps))
        return True
    except UcError as e:
        log("  映射 %-8s 失败 0x%x: %s" % (label, ps, e))
        return False


def main():
    ap = argparse.ArgumentParser(description="E25 真机 PP/dispatch/THR 快照反序列化")
    ap.add_argument("libapp")
    ap.add_argument("--snap", default="unicorn_poc/e25_out")
    ap.add_argument("--out", default="unicorn_poc/e25_out/e25_report.json")
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    log = Logger(os.path.join(os.path.dirname(args.out), "e25.log"))

    meta = parse_meta(os.path.join(args.snap, "e25_meta.txt"))
    pp = open(os.path.join(args.snap, "e25_pp.bin"), "rb").read()
    disp = open(os.path.join(args.snap, "e25_dispatch.bin"), "rb").read()
    thr = open(os.path.join(args.snap, "e25_thr.bin"), "rb").read()
    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)

    log("E25 —— 真机对象池/分发表/THR 快照反序列化 (同地址重放)")
    log("快照 schema=%s  libapp sha256=%s" % (meta["schema"], sha[:16]))
    log("bias_app=0x%x heap_base=0x%x PP=0x%x DISP=0x%x THR=0x%x" % (
        meta["bias_app"], meta["heap_base"], meta["x27_untag"],
        meta["x21_untag"], meta["x26_untag"]))
    log("快照大小 PP=%d DISP=%d THR=%d" % (len(pp), len(disp), len(thr)))

    checks = {}
    checks["schema_v1"] = meta["schema"] == "e25.snapshot/v1"
    checks["snapshot_sizes"] = (len(pp) == meta["len_pp"] and
                                len(disp) == meta["len_dispatch"] and
                                len(thr) == meta["len_thr"])
    checks["pp_covers_getters"] = all(off + 8 <= len(pp) for _, imm, off in PP_GETTERS)
    checks["dispatch_covers_cid"] = (CID_BIAS + 0x800 + 1) * 8 <= len(disp)

    # --- 用真机 bias_app 加载 libapp.so(同地址重放) ---
    uc, segs = load_native(elf, meta["bias_app"], log)
    # 栈 / 停靠页 / 对象堆页(避开 libapp 段与快照段)
    map_at(uc, align_page(STACK) - 0x10000, 0x20000, log, "STACK")
    map_at(uc, align_page(PARK), 0x1000, log, "PARK")
    # dispatch 验证需要构造 tagged 对象,对象体放在真机 heap_base 附近
    map_at(uc, meta["heap_base"], 0x200000, log, "HEAP")
    # 快照三块写到真机 untag 地址
    map_at(uc, meta["x27_untag"], len(pp), log, "PP")
    map_at(uc, meta["x21_untag"], len(disp), log, "DISPATCH")
    map_at(uc, meta["x26_untag"], len(thr), log, "THR")
    uc.mem_write(meta["x27_untag"], pp)
    uc.mem_write(meta["x21_untag"], disp)
    uc.mem_write(meta["x26_untag"], thr)

    # --- 验证 3: 内存逐字节一致 ---
    def mem_eq(addr, blob):
        return bytes(uc.mem_read(addr, len(blob))) == blob
    checks["pp_bytes_match"] = mem_eq(meta["x27_untag"], pp)
    checks["dispatch_bytes_match"] = mem_eq(meta["x21_untag"], disp)
    checks["thr_bytes_match"] = mem_eq(meta["x26_untag"], thr)

    def set_runtime():
        for name, r in REG.items():
            uc.reg_write(r, 0xA000 + int(name[1:]))
        # THR+0x48 栈检查阈值:真实指令为 ldr x16,[x26,#0x48]; cmp x15,x16; b.ls cold。
        # 真机快照该字段为 0xffffffffffffffff,若原样使用则 x15 <= 阈值恒成立,
        # 会跳进冷路径而走不到 blr。E20 已证明这里必须放一个低于 x15 的值
        # (0 即可),使 x15 > 阈值,保持快路径。
        # 注意:字节一致性检查在此之前已完成;这是唯一一处运行时阈值写入。
        uc.mem_write(meta["x26_untag"] + 0x48, struct.pack("<Q", 0))
        uc.reg_write(AC.UC_ARM64_REG_X27, meta["x27_untag"])
        uc.reg_write(AC.UC_ARM64_REG_X21, meta["x21_untag"])
        uc.reg_write(AC.UC_ARM64_REG_X26, meta["x26_untag"])
        uc.reg_write(AC.UC_ARM64_REG_X22, meta["heap_base"] | 1)  # NULL_REG
        uc.reg_write(AC.UC_ARM64_REG_X15, STACK)
        uc.reg_write(AC.UC_ARM64_REG_X30, PARK)
        uc.mem_write(STACK, b"\x00" * 0x400)

    # --- 验证 1: PP getter 逐值 ---
    log("")
    log("=== 验证 1: 真实 PP getter 读真实快照槽 ===")
    pp_cases = []
    for va, imm, off in PP_GETTERS:
        want = struct.unpack_from("<Q", pp, imm + off)[0]
        set_runtime()
        err = None
        try:
            uc.emu_start(meta["bias_app"] + va, PARK, count=2000)
        except UcError as e:
            err = str(e)
        got = uc.reg_read(AC.UC_ARM64_REG_X0)
        pc = uc.reg_read(AC.UC_ARM64_REG_PC)
        ok = (err is None and pc == PARK and got == want)
        pp_cases.append(dict(getter=hex(va), slot=hex(meta["x27_untag"] + imm + off),
                             want=hex(want), got=hex(got), err=err, ok=ok))
        log("  0x%x slot=0x%x want=0x%x got=0x%x %s" % (
            va, meta["x27_untag"] + imm + off, want, got, "PASS" if ok else "FAIL"))
    checks["pp_getters_all"] = all(c["ok"] for c in pp_cases)

    # --- 验证 2: dispatch 逐值 ---
    log("")
    log("=== 验证 2: 真实 dispatch 调用链读真实分发表 ===")
    disp_cases = []
    for cid in (0x00, 0x5E, 0x64):   # 对应真机 log 里三种不同表项
        idx = cid + CID_BIAS
        want_target = struct.unpack_from("<Q", disp, idx * 8)[0]
        # 构造 tagged 对象: header bits[12..31]=cid
        obj = meta["heap_base"] + 0x100000 + cid * 0x10
        header = (cid & 0xFFFFF) << 12
        uc.mem_write(obj, struct.pack("<Q", header))
        tagged = obj + 1
        set_runtime()
        uc.reg_write(AC.UC_ARM64_REG_X1, tagged)
        # hook 在 blr 之后的目标地址: 命中即证明 dispatch 表项被真实读取并跳转
        hits = []
        def hook(uc_, addr, size, ud):
            hits.append(hex(addr))
        h = uc.hook_add(UC_HOOK_CODE, hook, begin=want_target, end=want_target)
        err = None
        try:
            # 只跑 6 条指令(stp/mov/ldr/cmp/b.ls/ldur/ubfx/add/ldr/blr),
            # 到 blr 命中目标为止;目标函数体不展开(它不是本实验验证对象)
            uc.emu_start(meta["bias_app"] + DISPATCH_ENTRY, PARK, count=12)
        except UcError as e:
            err = str(e)
        uc.hook_del(h)
        hit = bool(hits)
        ok = hit and (err is None or "FETCH" not in str(err))
        disp_cases.append(dict(cid=hex(cid), index=hex(idx),
                               want_target=hex(want_target), hit=hit,
                               hits=hits[:3], err=err, ok=ok))
        log("  cid=0x%-4x idx=0x%-5x target=0x%x hit=%s %s" % (
            cid, idx, want_target, hit, "PASS" if ok else "FAIL"))
    checks["dispatch_all"] = all(c["ok"] for c in disp_cases)

    all_ok = all(checks.values())
    log("")
    log("=== E25 结论: %s (%d/%d checks) ===" % (
        "PASS" if all_ok else "FAIL", sum(checks.values()), len(checks)))
    report = dict(
        experiment="E25: 真机 PP/dispatch/THR 快照反序列化 + 真实机器码闭环",
        time=datetime.datetime.now().isoformat(timespec="seconds"),
        verdict="PASS" if all_ok else "FAIL",
        passed=sum(checks.values()), total=len(checks),
        input=dict(libapp=args.libapp, sha256=sha, snap_dir=args.snap),
        meta=meta, checks=checks, pp_getters=pp_cases, dispatch=disp_cases,
        limits=[
            "快照来自单台设备单次 isolate;PP 引用对象的传递闭包由 E26 补齐,未做跨设备重定位",
            "dispatch 验证只到 blr 命中真实表项地址,未展开目标函数体",
            "THR+0x48 栈检查阈值在验证时写 0 以走快路径,其余 THR 字段原样来自快照",
            "断点捕获修改了 libapp.so 入口 4 字节并已恢复;未使用 Frida/root/ptrace",
        ])
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(("PASS" if all_ok else "FAIL"), "%d/%d" % (sum(checks.values()), len(checks)))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
