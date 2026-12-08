#!/usr/bin/env python3
"""E34 —— 从真机卡点现场(PC + 全寄存器 + 栈窗口 + 全快照)精确恢复回放。

与 E27 从 body 入口用合成栈跑 603 条不同,E34 用 faee_probe 在同一次真机
运行的 libflutter+0x8D9CEC 下断现场:
  - snap_pc: 卡点 PC(brk 处,真机 x9 已加载 [x0+8] 的有效堆对象)
  - full_x0..x30: 卡点全部通用寄存器(原样写回)
  - e25_stack.bin: 物理 SP-0x400..+0x1C00 的真实栈窗口(同地址映射)
  - E25/E26 其余段: PP/dispatch/THR/TLS/libflutter RW/native 闭包(同地址)

这样绕过"从 body 入口重建动态栈对象"的不可能任务,直接验证 FAEE 的核心
能力:给定任意真机断点现场快照,离线精确恢复并继续单步/执行。

用法:
  py -3.12 unicorn_poc/e34_trap_restore.py \
      analysis/autobuild/binaries/lib/arm64-v8a/libapp.so \
      --libflutter analysis/autobuild/binaries/lib/arm64-v8a/libflutter.so \
      --snap unicorn_poc/e34_out/trap_snap \
      --out unicorn_poc/e34_out/e34_restore.json --debug
"""
from __future__ import annotations
import argparse
import datetime
import json
import os
import re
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
from e25_snapshot import (PARK, STACK, REG, align_page, load_native,
                          map_at, parse_meta)

PC = AC.UC_ARM64_REG_PC
HEAP_SPAN = 0x100000000


def write_snapshot_region(uc, base, blob, log, label):
    """写入整段 dump。优先批量(整段 1 次 Unicorn 调用),仅稀疏区回退逐页。

    16/32MB 全堆/isolate dump 若逐页 mem_read+mem_map+mem_write(8192~16384 次
    Python→Unicorn 往返)会非常慢;批量路径把它压到 1~2 次。
    """
    if not blob or base is None:
        return
    ps = align_page(base)
    pe = align_page(base + len(blob) + 0xFFF)
    prot = UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC
    # 快路径 A:整段已映射 → 一次写
    try:
        uc.mem_write(base, blob)
        log("  写入 %-16s @0x%x (%d bytes, bulk-write)" %
            (label, base, len(blob)))
        return
    except UcError:
        pass
    # 快路径 B:整段未映射 → 一次 map + 一次写
    try:
        uc.mem_map(ps, pe - ps, prot)
        uc.mem_write(base, blob)
        log("  映射+写入 %-12s @0x%x (%d bytes, bulk-map)" %
            (label, base, len(blob)))
        return
    except UcError:
        pass
    # 回退:稀疏区逐页(部分已映射)
    written = 0
    for off in range(0, len(blob), 0x1000):
        addr = base + off
        chunk = blob[off:off + 0x1000]
        try:
            uc.mem_read(addr, 1)
        except UcError:
            try:
                uc.mem_map(align_page(addr), 0x1000, prot)
            except UcError:
                pass
        try:
            uc.mem_write(addr, chunk)
            written += len(chunk)
        except UcError:
            pass
    log("  写入 %-16s @0x%x (%d/%d bytes, paged)" %
        (label, base, written, len(blob)))


def main():
    ap = argparse.ArgumentParser(description="E34 卡点现场精确恢复回放")
    ap.add_argument("libapp")
    ap.add_argument("--libflutter", default="")
    ap.add_argument("--snap", required=True)
    ap.add_argument("--out", default="unicorn_poc/e34_out/e34_restore.json")
    ap.add_argument("--max-insns", type=int, default=20000)
    ap.add_argument("--heap-span", type=int, default=16777216)
    ap.add_argument("--heap-dump", action="store_true",
                    help="加载 e25_heap_full.bin(16MB 整段堆)覆盖零页,验证内存覆盖假设")
    ap.add_argument("--iso-dump", action="store_true",
                    help="加载 e25_iso_full.bin(16MB isolate 邻近区),覆盖 GOT 重定位目标")
    ap.add_argument("--no-lse", action="store_true",
                    help="清除 libflutter LSE feature flag,让 casl 走 ldxr/stxr 兼容路径")
    ap.add_argument("--irregexp", action="store_true",
                    help="把 FLAG_interpret_irregexp 置 1(LocalSend 3.11.5: libflutter+0xaf5170),避免 RegExp JIT")
    ap.add_argument("--stop-at-return", action="store_true",
                    help="执行到现场 x30(函数返回地址)就停下,便于读取返回值")
    ap.add_argument("--stop-pc", default="",
                    help="U9: 执行到指定 PC 就停下(v:十六进制表示 libapp vaddr,否则为绝对地址)")
    ap.add_argument("--decode-result", action="store_true",
                    help="按 Dart AOT 对象布局解码 x0 返回值(category/scopes/breaking/text)")
    ap.add_argument("--truth", default="",
                    help="可选:期望值 JSON,与 --decode-result 逐字段对照")
    ap.add_argument("--patch-svc", default="",
                    help="逗号分隔的 PC 十六进制列表：运行前把这些 svc 改成 nop(需先由一次探测运行定位)")
    ap.add_argument("--svc-zero", action="store_true",
                    help="把运行期生成的 svc 系统调用改为 nop 并令 x0=0；仅用于 CPU 兼容，日志逐次记录")
    ap.add_argument("--direct-entry-vaddr", default="",
                    help="U9: 跳过卡点现场,直接从 libapp 内指定 AOT vaddr 开始(十六进制,如 bb4c14)")
    ap.add_argument("--direct-x0", default="",
                    help="U9: direct 模式下写入 x0(context) 的十六进制值")
    ap.add_argument("--direct-x1", default="",
                    help="U9: direct 模式下写入 x1 的十六进制实参(如 tagged String 指针)")
    ap.add_argument("--direct-stack", default="0x7000002000",
                    help="U9: direct 模式使用的零页栈地址(默认 0x7000002000)")
    ap.add_argument("--direct-arg-on-stack", action="store_true",
                    help="U9: 把 --direct-x1 同时写到 [x15],供 Dart wrapper 从栈取参")
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    log = Logger(os.path.join(os.path.dirname(args.out), "e34_restore.log"))

    meta = parse_meta(os.path.join(args.snap, "e25_meta.txt"))
    if not meta.get("snap_pc") or not meta.get("snap_stack_base"):
        print("FAIL: 快照缺少 snap_pc/snap_stack_base(需 E34 版探针重抓)")
        return 1
    pp = open(os.path.join(args.snap, "e25_pp.bin"), "rb").read()
    disp = open(os.path.join(args.snap, "e25_dispatch.bin"), "rb").read()
    thr = open(os.path.join(args.snap, "e25_thr.bin"), "rb").read()
    stack = open(os.path.join(args.snap, "e25_stack.bin"), "rb").read()
    def rb(name):
        p = os.path.join(args.snap, name)
        return open(p, "rb").read() if os.path.exists(p) else None
    native, native2, native3 = rb("e25_native.bin"), rb("e25_native2.bin"), rb("e25_native3.bin")
    tls, rw1, rw2 = rb("e25_tls.bin"), rb("e25_flutter_rw1.bin"), rb("e25_flutter_rw2.bin")
    fg6620, iso20 = rb("e25_flutter_g6620.bin"), rb("e25_iso20.bin")
    rwptr_blobs = [(base, rb("e25_rwptr%02d.bin" % i))
                   for i, (base, length) in enumerate(meta.get("rwptrs", []))]
    rwptr_blobs = [(b, blob) for b, blob in rwptr_blobs if blob]
    # E34: 卡点寄存器指向的堆对象窗口(含 x9 目标)。用原始文件路径解析,
    # 不依赖 parse_meta(它不认识 hobj* 字段)。
    heapobj_blobs = []
    import re as _re
    for k, v in meta.get("raw", {}).items() if isinstance(meta.get("raw"), dict) else []:
        m = _re.match(r"hobj(\d+)_base", k)
        if m:
            heapobj_blobs.append((v, rb("e25_hobj%02d.bin" % int(m.group(1)))))
    if not heapobj_blobs:
        # 直接从 meta.txt 文本解析
        for line in open(os.path.join(args.snap, "e25_meta.txt"), encoding="utf-8"):
            line = line.strip()
            m = _re.match(r"hobj(\d+)_base=0x([0-9a-fA-F]+)", line)
            if m:
                heapobj_blobs.append((int(m.group(2), 16),
                                      rb("e25_hobj%02d.bin" % int(m.group(1)))))
    heapobj_blobs = [(b, blob) for b, blob in heapobj_blobs if blob]
    # U9: Dart 函数入口卡点的 x15(SP)栈窗口,与物理 SP 窗口不同。
    dart_stack, dart_stack_base = rb("e25_dart_stack.bin"), 0
    lse_flag_vaddr = 0xAB751C  # Billd 历史默认；新快照 meta 会覆盖
    iso_pre_base = 0
    for line in open(os.path.join(args.snap, "e25_meta.txt"), encoding="utf-8"):
        line = line.strip()
        m = re.match(r"dart_stack_base=0x([0-9a-fA-F]+)", line)
        if m:
            dart_stack_base = int(m.group(1), 16)
        m = re.match(r"lse_flag_vaddr=0x([0-9a-fA-F]+)", line)
        if m:
            lse_flag_vaddr = int(m.group(1), 16)
        m = re.match(r"iso_pre_base=0x([0-9a-fA-F]+)", line)
        if m:
            iso_pre_base = int(m.group(1), 16)

    data = open(args.libapp, "rb").read()
    elf = Elf64(data)
    bias = meta["bias_app"]
    start = meta["snap_pc"]

    log("E34 —— 卡点现场精确恢复 (snap_pc=0x%x)" % start)
    log("bias_app=0x%x bias_flutter=0x%x heap=0x%x" % (
        bias, meta["bias_flutter"], meta["heap_base"]))
    log("x0=0x%x x9=0x%x x15=0x%x stack_base=0x%x" % (
        meta["full_regs"].get(0, 0), meta["full_regs"].get(9, 0),
        meta["full_regs"].get(15, 0), meta["snap_stack_base"]))

    # E38 边界判定:收集所有静态映射的可执行PT_LOAD区间。取指失败(FETCH_UNMAPPED)
    # 若目标落在这些区间之外,说明是运行期生成的JIT代码,不是漏dump —— 堆/页
    # dump 再多也无法覆盖,应如实标注边界而非继续补页。
    static_exec_ranges = []  # [(start, end, label)]

    def collect_exec_ranges(e, base, label):
        for p in e.seg_by_type(PT_LOAD):
            if p["flags"] & 1:  # PF_X
                s = base + p["vaddr"]
                static_exec_ranges.append((s, s + p["memsz"], label))

    collect_exec_ranges(elf, bias, "libapp.so")
    uc, _ = load_native(elf, bias, log, label="libapp.so")

    # E37: 大区(HEAP/ISO 16~32MB)必须在所有子区之前整段映射 —— 否则与
    # rwptr/tls/thr/native 等子区重叠,整段 map 失败后逐页回退(8192~16384 次
    # Python→Unicorn 往返,32MB 需 4 分钟)。此时无重叠,一次 map+write 即可。
    # 后续子区 map_at 虽因已映射失败,但 mem_write 会直接覆盖对应页(更精确的真机值)。
    hb = meta["heap_base"]
    iso_base = meta.get("iso_full_base") or (meta["tls_base"] & 0xFFFFFFFFFF000000)
    big_regions = []
    if args.heap_dump:
        hd = rb("e25_heap_full.bin")
        if hd:
            big_regions.append((hb, hd, "HEAP_FULL"))
    if args.iso_dump:
        idump = rb("e25_iso_full.bin")
        if idump and iso_base:
            big_regions.append((iso_base, idump, "ISO_FULL"))
    for baddr, blob, label in big_regions:
        ps = align_page(baddr)
        pe = align_page(baddr + len(blob) + 0xFFF)
        uc.mem_map(ps, pe - ps, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        uc.mem_write(baddr, blob)
        log("  预映射 %-12s @0x%x..0x%x (%d bytes, bulk)" %
            (label, ps, pe, len(blob)))
        # U9: Dart 侧常常直接用 0xB4.. tagged native 指针访存；Unicorn 不做 TBI，
        # 因此给大区建同内容 tagged 别名（不是伪造数据，只是地址别名）。
        tb = baddr | 0xB400000000000000
        uc.mem_map(align_page(tb), pe - ps, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        uc.mem_write(tb, blob)
        log("  预映射 %-12s @0x%x (tagged alias)" % (label, tb))
    iso_pre = rb("e25_iso_pre.bin")
    if iso_pre and iso_pre_base:
        ps = align_page(iso_pre_base)
        pe = align_page(iso_pre_base + len(iso_pre) + 0xFFF)
        uc.mem_map(ps, pe - ps, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        uc.mem_write(iso_pre_base, iso_pre)
        log("  预映射 %-12s @0x%x..0x%x (%d bytes, bulk)" %
            ("ISO_PRE", ps, pe, len(iso_pre)))
        tb = iso_pre_base | 0xB400000000000000
        uc.mem_map(align_page(tb), pe - ps, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        uc.mem_write(tb, iso_pre)
        log("  预映射 ISO_PRE     @0x%x (tagged alias)" % tb)

    if args.libflutter and meta.get("bias_flutter"):
        fdata = open(args.libflutter, "rb").read()
        collect_exec_ranges(Elf64(fdata), meta["bias_flutter"], "libflutter.so")
        load_native(Elf64(fdata), meta["bias_flutter"], log, uc=uc, label="libflutter.so")
        for label, blob, vaddr in (
                ("FLUTTER_RW1", rw1, meta.get("flutter_rw1_vaddr")),
                ("FLUTTER_RW2", rw2, meta.get("flutter_rw2_vaddr"))):
            if blob and vaddr is not None:
                uc.mem_write(meta["bias_flutter"] + vaddr, blob)
                log("  覆盖 %-12s @0x%x (%d bytes)" % (
                    label, meta["bias_flutter"] + vaddr, len(blob)))
        if fg6620 and meta.get("flutter_g6620_base"):
            gb = meta["flutter_g6620_base"]
            map_at(uc, gb, len(fg6620), log, "FLUTTER_G6620")
            uc.mem_write(gb, fg6620)
            map_at(uc, gb | 0xB400000000000000, len(fg6620), log, "FLUTTER_G6620_TAG")
            uc.mem_write(gb | 0xB400000000000000, fg6620)
        if iso20 and meta.get("iso20_base"):
            ib = meta["iso20_base"]
            map_at(uc, ib, len(iso20), log, "ISO20")
            uc.mem_write(ib, iso20)
            map_at(uc, ib | 0xB400000000000000, len(iso20), log, "ISO20_TAG")
            uc.mem_write(ib | 0xB400000000000000, iso20)

    # 物理 SP 栈窗口(真机地址,同地址映射),必须足够覆盖 snap_stack_base..+len
    map_at(uc, align_page(meta["snap_stack_base"]) - 0x1000,
           (meta["snap_stack_len"] + 0x3000) & ~0xFFF, log, "STACK_TRAP")
    uc.mem_write(meta["snap_stack_base"], stack)
    log("  写入 STACK_TRAP @0x%x (%d bytes)" % (meta["snap_stack_base"], len(stack)))
    if dart_stack and dart_stack_base:
        # 下探 64KB：Dart 栈帧可能比现场 x15 低数 KB，零页写入可避免误判为缺口。
        map_at(uc, align_page(dart_stack_base) - 0x10000,
               (len(dart_stack) + 0x20000) & ~0xFFF, log, "STACK_DART_X15")
        uc.mem_write(dart_stack_base, dart_stack)
        log("  写入 STACK_DART_X15 @0x%x (%d bytes)" %
            (dart_stack_base, len(dart_stack)))
    # 兼容旧脚本里 blr 落点 PARK
    map_at(uc, align_page(PARK), 0x1000, log, "PARK")

    # E37: HEAP/ISO 大区已在最前面整段预映射(见上方 big_regions)。
    # 若未开启 dump 选项,按原样映射零页 HEAP 保证基础可运行。
    if not args.heap_dump:
        map_at(uc, hb, args.heap_span, log, "HEAP")
    # E34: 写回卡点寄存器指向的堆对象窗口(覆盖零页)
    for i, (base, blob) in enumerate(heapobj_blobs):
        try:
            uc.mem_write(base, blob)
            log("  写入 HOBJ%-2d @0x%x (%d bytes)" % (i, base, len(blob)))
        except UcError as e:
            log("  写入 HOBJ%-2d @0x%x 失败: %s" % (i, base, e))
    # 卡点位于 libflutter C++ helper,x21/x27 已被复用(x21=栈,x27=TLS),
    # e25snap 抓到的 pp/dispatch 不是真表 —— 原样保留 trap 寄存器,只补 THR。
    map_at(uc, meta["x26_untag"], len(thr), log, "THR")
    uc.mem_write(meta["x26_untag"], thr)
    # E36: 真机 x26 是 TBI tagged 指针(0xB4..),后续 ldr 用 tagged 地址访问 THR。
    # 为 THR 建 tagged 别名(只覆盖 thr 长度,成本小),内容取 ISO_FULL 对应页。
    tb = meta["x26_untag"] | 0xB400000000000000
    map_at(uc, tb, len(thr), log, "THR_TAG")
    if args.iso_dump and iso_base and any(r[2] == "ISO_FULL" for r in big_regions):
        _iso = [r[1] for r in big_regions if r[2] == "ISO_FULL"][0]
        off = meta["x26_untag"] - iso_base
        if 0 <= off < len(_iso):
            uc.mem_write(tb, _iso[off:off + len(thr)])
        else:
            uc.mem_write(tb, thr)
    else:
        uc.mem_write(tb, thr)
    # 兼容:若 x21/x27 指向已映射区(真表地址),仍写入以供深层 Dart 代码使用;
    # 卡点现场它们是栈/TLS,写入会失败,忽略即可。
    for b, blob, label in ((meta["x27_untag"], pp, "PP"),
                           (meta["x21_untag"], disp, "DISPATCH")):
        if b and b != meta["x26_untag"]:
            try:
                uc.mem_write(b, blob)
                log("  写入 %-10s @0x%x (兼容路径)" % (label, b))
            except UcError:
                pass
            # U9: Dart AOT 的 x21/x27 在真机是 TBI tagged 指针，Unicorn 不做
            # 顶层字节忽略；为同一份真机表建立 tagged 别名，避免 dispatch 读取落空。
            tb2 = b | 0xB400000000000000
            map_at(uc, tb2, len(blob), log, label + "_TAG")
            try:
                uc.mem_write(tb2, blob)
            except UcError:
                pass
    if native and meta.get("native_base") and meta.get("thr670_untag"):
        raw = meta["native_base"] | 0xB400000000000000
        for b in (meta["native_base"], raw):
            map_at(uc, b, len(native), log, "NATIVE")
            uc.mem_write(b, native)
    if native2 and meta.get("class_base") and meta.get("cls670_untag"):
        raw = meta["class_base"] | 0xB400000000000000
        for b in (meta["class_base"], raw):
            map_at(uc, b, len(native2), log, "CLASS")
            uc.mem_write(b, native2)
    if native3 and meta.get("native3_base") and meta.get("thr78_untag"):
        raw = meta["native3_base"] | 0xB400000000000000
        for b in (meta["native3_base"], raw):
            map_at(uc, b, len(native3), log, "THR78")
            uc.mem_write(b, native3)
    if tls and meta.get("tls_base"):
        tp = meta["tls_page"] or align_page(meta["tls_base"])
        map_at(uc, tp, len(tls), log, "TLS")
        uc.mem_write(tp, tls)
        uc.reg_write(AC.UC_ARM64_REG_TPIDR_EL0, meta["tls_base"])
    for i, (base, blob) in enumerate(rwptr_blobs):
        write_snapshot_region(uc, base, blob, log, "RWPTR%d" % i)
        write_snapshot_region(uc, base | 0xB400000000000000, blob,
                              log, "RWPTR%d_TAG" % i)

    # --- 现场:全部通用寄存器原样写回(卡点 x9 已加载有效对象) ---
    for name, r in REG.items():
        uc.reg_write(r, 0xA000 + int(name[1:]))
    for i, val in meta.get("full_regs", {}).items():
        uc.reg_write(REG["x%d" % i], val)
    # 真机 trap x15=1 是 C++ 临时值,不是 Dart SP;Dart SP 用物理 sp(已由栈窗口映射地址体现)。
    # 卡点代码全用 [sp,#imm]/[x29],故物理 sp 必须是真机 trap 时的 sp。
    # snap_stack_base = sp - 0x400, 栈窗口在 handler 里按 sp 捕获。
    uc.reg_write(AC.UC_ARM64_REG_SP, meta["snap_stack_base"] + 0x400)

    # U9: 直接调用模式——不回放卡点现场,用真机快照的运行时表 + 新栈 + 指定实参
    # 从 AOT 函数体入口起跑,避开 Dart_InvokeClosure 的 wrapper/JIT 路径。
    if args.direct_entry_vaddr:
        vaddr = int(args.direct_entry_vaddr, 16)
        start = bias + vaddr
        dstack = int(args.direct_stack, 16)
        map_at(uc, align_page(dstack) - 0x1000, 0x20000, log, "STACK_DIRECT")
        uc.mem_write(dstack, b"\x00" * 0x1000)
        if args.direct_arg_on_stack and args.direct_x1:
            uc.mem_write(dstack, struct.pack("<Q", int(args.direct_x1, 16)))
        # 以真机 trap 现场为基线(保留 x9/x19 等 C++ 辅助函数依赖的寄存器),
        # 再覆盖调用专用的少数寄存器；不能全部置哑值。
        for i, val in meta.get("full_regs", {}).items():
            uc.reg_write(REG["x%d" % i], val)
        uc.reg_write(REG["x0"], int(args.direct_x0, 16) if args.direct_x0 else 0xA000)
        if args.direct_x1:
            uc.reg_write(REG["x1"], int(args.direct_x1, 16))
        uc.reg_write(REG["x15"], dstack)
        uc.reg_write(AC.UC_ARM64_REG_SP, dstack)
        uc.reg_write(REG["x30"], PARK)
        uc.reg_write(REG["x21"], meta["x21_untag"])
        uc.reg_write(REG["x26"], meta["x26_untag"] | 0xB400000000000000)
        uc.reg_write(REG["x27"], meta["x27_untag"])
        uc.reg_write(REG["x22"], hb | 1)
        uc.reg_write(REG["x28"], 0x800000000 | (hb >> 32))
        if tls and meta.get("tls_base"):
            uc.reg_write(AC.UC_ARM64_REG_TPIDR_EL0, meta["tls_base"])
        ret_addr = 0  # emu_start(until=PARK) 负责停止
        log("U9 DIRECT: start=0x%x (vaddr=0x%x) x1=0x%x x15=0x%x" % (
            start, vaddr, uc.reg_read(REG["x1"]), dstack))

    trace, mem_events = [], []
    first_error = {"kind": None}
    ret_addr = (0 if args.direct_entry_vaddr else
                meta["full_regs"].get(30, 0) if args.stop_at_return else 0)

    svc_hits = []
    if args.stop_pc:
        sp = args.stop_pc
        stop_pc = (meta["bias_app"] + int(sp[2:], 16) if sp.startswith("v:")
                   else int(sp, 16))
        log("U9 STOP-PC=0x%x" % stop_pc)
    else:
        stop_pc = 0
    throw_addr = (meta["bias_flutter"] + 0x8EB0DC
                  if args.direct_entry_vaddr and args.debug else 0)

    def on_code(uc_, addr, size, user):
        if throw_addr and addr == throw_addr:
            try:
                dump = []
                for i in range(0, 9):
                    dump.append("x%d=0x%x" % (i, uc_.reg_read(REG["x%d" % i])))
                log("U9 THROW " + " ".join(dump))
                for i in (1, 2):
                    p = uc_.reg_read(REG["x%d" % i]) & 0x00FFFFFFFFFFFFFE
                    if p > 0x10000:
                        log("U9 THROW x%d mem@0x%x: %s" %
                            (i, p, bytes(uc_.mem_read(p, 0x40)).hex(" ")))
            except (UcError, TypeError):
                pass
        if stop_pc and addr == stop_pc and len(trace) > 0:
            log("U9 STOP-PC hit: x0=0x%x x1=0x%x x2=0x%x x29=0x%x" % (
                uc_.reg_read(REG["x0"]), uc_.reg_read(REG["x1"]),
                uc_.reg_read(REG["x2"]), uc_.reg_read(REG["x29"])))
            uc_.emu_stop()
            return
        if ret_addr and addr == ret_addr and len(trace) > 0:
            uc_.emu_stop()
            return
        if args.svc_zero:
            try:
                w = struct.unpack("<I", uc_.mem_read(addr, 4))[0]
                if (w & 0xFF00001F) == 0xD4000001:  # svc #imm
                    syscall_no = uc_.reg_read(REG["x8"])
                    uc_.mem_write(addr, b"\x1f\x20\x03\xd5")  # nop
                    uc_.reg_write(REG["x0"], 0)
                    uc_.reg_write(PC, addr + 4)
                    svc_hits.append((hex(addr), syscall_no))
            except UcError:
                pass
        if args.debug and addr == start:
            log("DEBUG start_pc regs " + " ".join(
                "%s=0x%x" % (n, uc_.reg_read(REG[n]))
                for n in ("x0", "x1", "x8", "x9", "x15", "x29")))
            try:
                log("DEBUG [x0+8]=0x%x" % struct.unpack(
                    "<Q", uc_.mem_read(uc_.reg_read(REG["x0"]) + 8, 8))[0])
            except UcError as e:
                log("DEBUG [x0+8] unmapped: %s" % e)
        if len(trace) < args.max_insns:
            trace.append(addr)
        if len(trace) >= args.max_insns:
            try:
                uc_.emu_stop()
            except Exception:
                pass

    def classify_boundary(kind, addr):
        """E38: 取指失败且目标不在任何静态可执行段内 => 运行期JIT代码边界。
        这类目标由 PLT/GOT 间接跳转(br x17)指向,不是快照漏 dump,补页无收益。"""
        if kind != "FETCH_UNMAPPED":
            return None
        a = addr & 0x00FFFFFFFFFFFFFF  # 去 ARM64 TBI 顶层标签
        for s, e, label in static_exec_ranges:
            if s <= a < e:
                return None  # 静态段内,属真正的漏映射/未加载
        return "JIT_RUNTIME"

    def on_mem_invalid(uc_, access, addr, size, value, user):
        # U9: ARM64 TBI 顶层字节 0xB4 的 tagged 指针可能指向之前只映射了
        # untagged 别名的代码/数据页。按真实 TBI 语义为该页建同内容别名，
        # 不修改任何快照数据。
        if access in (UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED,
                      UC_MEM_FETCH_UNMAPPED) and (addr >> 56) == 0xB4:
            untag = addr & 0x00FFFFFFFFFFFFFF
            ps = align_page(untag)
            try:
                src = bytes(uc_.mem_read(ps, 0x1000))
                tp = ps | 0xB400000000000000
                uc_.mem_map(tp, 0x1000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
                uc_.mem_write(tp, src)
                log("U9 TBI alias @0x%x -> 0x%x" % (tp, ps))
                return True
            except UcError:
                pass
        kind = {
            UC_MEM_READ_UNMAPPED: "READ_UNMAPPED",
            UC_MEM_WRITE_UNMAPPED: "WRITE_UNMAPPED",
            UC_MEM_FETCH_UNMAPPED: "FETCH_UNMAPPED",
            UC_MEM_READ_PROT: "READ_PROT",
            UC_MEM_WRITE_PROT: "WRITE_PROT",
            UC_MEM_FETCH_PROT: "FETCH_PROT",
        }.get(access, str(access))
        pc_ = trace[-1] if trace else 0
        boundary = classify_boundary(kind, addr)
        ev = dict(kind=kind, access=access, addr=addr, size=size, pc=pc_,
                  boundary=boundary,
                  regs={n: hex(uc_.reg_read(REG[n]))
                        for n in ("x0", "x1", "x8", "x9", "x15", "x21",
                                  "x26", "x27", "x29", "x30")})
        mem_events.append(ev)
        if first_error["kind"] is None:
            first_error.update(ev)
            if boundary == "JIT_RUNTIME":
                log("E38 边界: 取指目标 0x%x 不在任何静态可执行段内,判定为"
                    "运行期JIT代码(非漏dump,补页无收益)" % addr)
        return False

    # E36: 可选清 LSE feature flag(libflutter+0xab751c),让 0x481050 casl 走 ldxr 兼容路径。
    # Unicorn 2.1.4 不支持 ARM64 LSE 原子指令;真机该 flag=1,回放清 0 属合法 CPU 特性适配。
    if args.no_lse and meta.get("bias_flutter"):
        flag_addr = meta["bias_flutter"] + lse_flag_vaddr
        try:
            uc.mem_write(flag_addr, b"\x00")
            log("E36 清 LSE flag @0x%x, readback=0x%x" %
                (flag_addr, uc.mem_read(flag_addr, 1)[0]))
        except UcError as e:
            log("E36 清 LSE flag 失败: %s" % e)

    if args.irregexp and meta.get("bias_flutter"):
        # LocalSend 3.11.5 的 FLAG_interpret_irregexp；真机 truth 也是在
        # FAEE_IRREGEXP=1 下取得的，离线回放必须保持同一 VM 配置。
        flag_addr = meta["bias_flutter"] + 0xAF5170
        try:
            uc.mem_write(flag_addr, b"\x01")
            log("U9 置 FLAG_interpret_irregexp @0x%x, readback=0x%x" %
                (flag_addr, uc.mem_read(flag_addr, 1)[0]))
        except UcError as e:
            log("U9 置 irregexp flag 失败: %s" % e)

    if args.patch_svc:
        for token in args.patch_svc.split(","):
            token = token.strip()
            if not token:
                continue
            pc = int(token, 16)
            try:
                uc.mem_write(pc, b"\x1f\x20\x03\xd5")
                log("预替换 svc @0x%x -> nop" % pc)
            except UcError as e:
                log("预替换 svc @0x%x 失败: %s" % (pc, e))

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_INVALID, on_mem_invalid)
    err = None
    try:
        uc.emu_start(start, PARK, count=args.max_insns)
    except UcError as e:
        err = str(e)

    result = None
    if args.decode_result:
        def u32(addr):
            return struct.unpack("<I", uc.mem_read(addr, 4))[0]

        def untag_compressed(c):
            if not (c & 1):
                return None
            return ((meta["heap_base"] | (c & 0xFFFFFFFF)) - 1) & 0xFFFFFFFFFFFFFFFF

        def u64(addr):
            return struct.unpack("<Q", uc.mem_read(addr, 8))[0]

        x0 = uc.reg_read(REG["x0"]) & 0x00FFFFFFFFFFFFFF
        obj = x0 - 1
        result = dict(return_ptr=hex(uc.reg_read(REG["x0"])),
                      obj=hex(obj) if obj >= 0 else None)
        # U9 调试：记录 x0 指向区域的原始字节与可能的 handle 链，用于判定
        # Dart_Handle / 原始 Dart 对象 / 中间包装对象的区别。
        try:
            result["raw_obj_hex"] = bytes(uc.mem_read(x0 & ~1, 0x40)).hex(" ")
            chain = []
            result["handle_chain"] = chain
            p = x0 & ~1
            for _ in range(8):
                hdr = u32(p)
                nxt = u64(p + 8)
                chain.append(dict(addr=hex(p), header=hex(hdr),
                                  cid=(hdr >> 12) & 0xFFFFF, next=hex(nxt)))
                if not nxt or nxt == p:
                    break
                p = nxt
            result["handle_chain"] = chain
        except (UcError, struct.error):
            pass
        try:
            result["cid"] = (u32(obj) >> 12) & 0xFFFFF
            cat = untag_compressed(u32(obj + 0x08))
            scopes = untag_compressed(u32(obj + 0x0c))
            breaking = untag_compressed(u32(obj + 0x10))
            text = untag_compressed(u32(obj + 0x14))
            result["category"] = dict(ptr=hex(cat or 0),
                                      cid=(u32(cat) >> 12) & 0xFFFFF if cat else None,
                                      value=u32(cat + 0x08) if cat else None)
            if cat:
                result["category_raw"] = bytes(uc.mem_read(cat, 0x30)).hex(" ")
                result["category_words"] = [hex(u32(cat + i))
                                            for i in range(0, 0x20, 4)]
            result["scopes"] = dict(ptr=hex(scopes or 0),
                                    cid=(u32(scopes) >> 12) & 0xFFFFF if scopes else None,
                                    length=u32(scopes + 0x0c) >> 1 if scopes else None)
            if scopes:
                result["scopes_raw"] = bytes(uc.mem_read(scopes, 0x30)).hex(" ")
            result["breaking"] = dict(ptr=hex(breaking or 0),
                                      cid=(u32(breaking) >> 12) & 0xFFFFF if breaking else None,
                                      value=uc.mem_read(breaking + 0x08, 1)[0] if breaking else None)
            if text:
                tcid = (u32(text) >> 12) & 0xFFFFF
                n = u32(text + 0x08) >> 1
                raw = bytes(uc.mem_read(text + 0x10, min(n, 4096)))
                result["text"] = dict(ptr=hex(text), cid=tcid, length=n,
                                      value=raw.decode("ascii", errors="replace"))
            else:
                result["text"] = None
        except (UcError, struct.error) as e:
            result["decode_error"] = str(e)
        if args.truth:
            want = json.load(open(args.truth, encoding="utf-8"))
            checks = {}
            # U9: 对非 ChangelogEntry 返回值，逐字节对照真机 ToString/DUMP
            # 得到的原始对象字段；这是 AOT 静态代码端到端 truth 的通用口径。
            if "raw_obj_hex" in want:
                exp = "".join(want["raw_obj_hex"].split()).lower()
                got = "".join((result.get("raw_obj_hex") or "").split()).lower()
                # 对象头 size 字段决定有效长度；raw_obj_hex 为诊断多读了 0x40，
                # 之后的字节属于相邻对象，不能计入 truth。
                limit = len(exp) // 2
                chain = result.get("handle_chain") or []
                if chain:
                    hdr = int(chain[0]["header"], 16)
                    size = ((hdr >> 8) & 0xF) * 16
                    if size:
                        limit = min(limit, size)
                checks["raw_obj"] = bool(exp) and got[:limit * 2] == exp[:limit * 2]
            if "cid" in want and result.get("cid") is not None:
                checks["cid"] = result["cid"] == want["cid"]
            for k in ("category", "text", "breaking", "scopes"):
                if k not in want or k not in (result or {}):
                    continue
                w, g = want[k], result[k]
                if g is None:
                    checks[k] = False
                elif isinstance(w, dict):
                    checks[k] = all(g.get(f) == v for f, v in w.items())
                else:
                    checks[k] = g.get("value") == w
            result["truth_checks"] = checks
            result["truth_pass"] = bool(checks) and all(checks.values())

    last_pc = trace[-1] if trace else None
    if last_pc and err and "EXCEPTION" in err:
        try:
            log("DEBUG 异常 PC 指令字节: " +
                " ".join("%02x" % b for b in uc.mem_read(last_pc, 16)) +
                " x8=0x%x x0=0x%x" % (uc.reg_read(REG["x8"]), uc.reg_read(REG["x0"])))
        except (UcError, TypeError):
            pass
    log("")
    log("=== 结果 ===")
    log("已执行指令数=%d, 末条 PC=0x%x" % (len(trace), last_pc or 0))
    log("UcError=%s" % err)
    log("首个内存事件=%s" % (json.dumps(first_error, ensure_ascii=False)
                            if first_error["kind"] else "无"))
    verdict = "RESTORED_AND_PROGRESSED" if len(trace) > 1 else "STALLED"
    jit_boundary = (first_error.get("boundary") == "JIT_RUNTIME")
    if jit_boundary:
        verdict = "E38_JIT_BOUNDARY"
    report = dict(
        experiment="E34: 卡点现场精确恢复回放",
        time=datetime.datetime.now().isoformat(timespec="seconds"),
        verdict=verdict,
        setup=dict(snap_pc=hex(start), snap_stack_base=hex(meta["snap_stack_base"]),
                   heap_span=hex(args.heap_span), max_insns=args.max_insns),
        trap_regs={("x%d" % i): hex(v) for i, v in meta["full_regs"].items()},
        execution=dict(insns=len(trace), last_pc=hex(last_pc) if last_pc else None,
                       uc_error=err,
                       trace_tail=[hex(x) for x in trace[-80:]]),
        result=result,
        svc_hits=svc_hits,
        first_error=first_error if first_error["kind"] else None,
        mem_events=mem_events[:12],
        boundary=("JIT_RUNTIME" if jit_boundary else None),
        limits=[
            "本实验从真机 libflutter+0x8D9CEC 卡点现场恢复,不是从 body 入口端到端",
            "现场快照含 0x2000 栈窗口;更深层栈帧/新分配对象未覆盖时会在下一个卡点停下",
            "验证的是'断点现场离线恢复并继续执行'能力,非整函数 truth 对照",
        ] + (["E38: 首个取指失败目标不在静态可执行段内,判定为运行期JIT代码边界;"
              "非快照漏dump,补页无收益;需回真机断点再抓或按JIT迭代调试"]
             if jit_boundary else []))
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("RESTORED verdict=%s insns=%d last_pc=%s err=%s first_err=%s" % (
        verdict, len(trace), hex(last_pc) if last_pc else None, err,
        first_error.get("kind")))
    if result:
        print("RESULT " + json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
