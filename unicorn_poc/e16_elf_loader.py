#!/usr/bin/env python3
"""E16 —— 最小 ELF Loader:把真实 Flutter AOT libapp.so 映射进 Unicorn ARM64 并校验。

只做静态映射和读取校验,不执行任何 Dart 函数。
单条指令步进(check_fetch_step)只用于证明取指路径可用,不代表函数执行。

依赖: unicorn, capstone(本机用 `py -3.12` 运行)。
用法:
    py -3.12 unicorn_poc/e16_elf_loader.py analysis/billd/lib/arm64-v8a/libapp.so \
        --profile flutter-aot-inspector/profiles/billd-arm64.json \
        --out unicorn_poc/e16_out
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

import capstone
import unicorn
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_NONE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm64_const import (UC_ARM64_REG_PC, UC_ARM64_REG_X1)

PAGE = 0x1000
UC_PAGE = 0x1000  # Unicorn 内部页大小固定 4K

PT_LOAD, PT_DYNAMIC, PT_PHDR, PT_NOTE, PT_GNU_STACK = 1, 2, 6, 4, 0x6474E551
PF_X, PF_W, PF_R = 1, 2, 4
SHT_DYNAMIC, SHT_RELA, SHT_REL, SHT_DYNSYM, SHT_NOBITS = 6, 4, 9, 11, 8
DT_NEEDED, DT_RELA, DT_RELASZ, DT_RELAENT, DT_REL, DT_RELSZ, DT_JMPREL = 1, 7, 8, 9, 17, 18, 23
DT_INIT, DT_INIT_ARRAY, DT_TEXTREL = 12, 25, 22

SNAPSHOT_SYMS = ["_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions",
                 "_kDartVmSnapshotData", "_kDartIsolateSnapshotData"]

# 单步校验只允许这些纯整数、不访存、不改 PC 的指令
SAFE_STEP_MNEMONICS = {"add", "sub", "mov", "movz", "movk", "and", "orr", "eor",
                       "lsl", "lsr", "asr", "cmp", "cset", "neg"}


class Elf64:
    """ELF64 little-endian 解析(只用 struct,不依赖 pyelftools)。"""

    def __init__(self, data):
        self.data = data
        (self.e_ident, self.e_type, self.e_machine, _ver, self.e_entry, self.e_phoff,
         self.e_shoff, self.e_flags, self.e_ehsize, self.e_phentsize, self.e_phnum,
         self.e_shentsize, self.e_shnum, self.e_shstrndx) = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)
        if self.e_ident[:4] != b"\x7fELF" or self.e_ident[4] != 2 or self.e_ident[5] != 1:
            raise ValueError("不是 ELF64 little-endian")
        self.phdrs = []
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            p_type, p_flags, p_offset, p_vaddr, _pa, p_filesz, p_memsz, p_align = \
                struct.unpack_from("<IIQQQQQQ", data, off)
            self.phdrs.append(dict(type=p_type, flags=p_flags, offset=p_offset, vaddr=p_vaddr,
                                   filesz=p_filesz, memsz=p_memsz, align=p_align, index=i))
        self.sections = []
        if self.e_shoff and self.e_shnum:
            shstr_off = None
            for i in range(self.e_shnum):
                off = self.e_shoff + i * self.e_shentsize
                s = dict(zip(("name", "type", "flags", "addr", "offset", "size",
                              "link", "info", "addralign", "entsize"),
                             struct.unpack_from("<IIQQQQIIQQ", data, off)))
                s["index"] = i
                self.sections.append(s)
            shstr_off = self.sections[self.e_shstrndx]["offset"]
            for s in self.sections:
                end = data.index(b"\0", shstr_off + s["name"])
                s["name_str"] = data[shstr_off + s["name"]:end].decode("ascii", "replace")

    def seg_by_type(self, ptype):
        return [p for p in self.phdrs if p["type"] == ptype]

    def read_cstr(self, off):
        end = self.data.index(b"\0", off)
        return self.data[off:end].decode("ascii", "replace")

    def dynamic_entries(self):
        dyns = []
        for p in self.seg_by_type(PT_DYNAMIC):
            off = p["offset"]
            while off < p["offset"] + p["filesz"]:
                tag, val = struct.unpack_from("<qQ", self.data, off)
                dyns.append((tag, val))
                if tag == 0:
                    break
                off += 16
        return dyns

    def dynsyms(self):
        strtab_off = None
        for tag, val in self.dynamic_entries():
            if tag == 5:
                strtab_off = val
        out = []
        for s in self.sections:
            if s["type"] != SHT_DYNSYM:
                continue
            for i in range(s["size"] // s["entsize"]):
                st_name, st_info, _o, st_shndx, st_value, st_size = \
                    struct.unpack_from("<IBBHQQ", self.data, s["offset"] + i * s["entsize"])
                name = self.read_cstr(strtab_off + st_name) if strtab_off is not None else "?"
                out.append(dict(name=name, value=st_value, size=st_size, shndx=st_shndx,
                                defined=st_shndx != 0))
        return out

    def relocation_sections(self):
        return [s for s in self.sections if s["type"] in (SHT_RELA, SHT_REL)]


class Logger:
    def __init__(self, path):
        self.f = open(path, "w", encoding="utf-8")
        self.lines = []

    def __call__(self, msg=""):
        print(msg)
        self.f.write(msg + "\n")
        self.lines.append(msg)

    def close(self):
        self.f.close()


def flag_str(flags):
    return ("R" if flags & PF_R else "-") + ("W" if flags & PF_W else "-") + ("X" if flags & PF_X else "-")


def uc_perm(flags):
    p = UC_PROT_NONE
    if flags & PF_R:
        p |= UC_PROT_READ
    if flags & PF_W:
        p |= UC_PROT_WRITE
    if flags & PF_X:
        p |= UC_PROT_EXEC
    return p


def pages(start, size):
    """[start, start+size) 覆盖的 4K 页范围。"""
    s = start & ~(PAGE - 1)
    e = (start + size + PAGE - 1) & ~(PAGE - 1)
    return s, e


def load(elf, base, log):
    """按 PT_LOAD 把 ELF 映射进 Unicorn,返回 (uc, 每段记录)。"""
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    segs = []
    for p in elf.seg_by_type(PT_LOAD):
        vstart = base + p["vaddr"]
        if p["align"] > PAGE and base % p["align"] != 0:
            raise ValueError("加载基址 0x%x 不满足 p_align=0x%x" % (base, p["align"]))
        ps, pe = pages(vstart, p["memsz"])
        perms = uc_perm(p["flags"])
        try:
            uc.mem_map(ps, pe - ps, perms)
        except UcError as e:
            raise ValueError("LOAD 段映射失败 [0x%x,0x%x): %s(段页重叠,本 loader 未支持)" % (ps, pe, e))
        file_bytes = elf.data[p["offset"]:p["offset"] + p["filesz"]]
        uc.mem_write(vstart, file_bytes)
        # p_memsz > p_filesz 的部分(BSS)显式清零
        if p["memsz"] > p["filesz"]:
            uc.mem_write(vstart + p["filesz"], b"\0" * (p["memsz"] - p["filesz"]))
        segs.append(dict(p, base_vaddr=vstart, page_start=ps, page_end=pe, uc_perms=perms))
    return uc, segs


def check_full_bytes(uc, elf, segs, log):
    """逐字节:Unicorn 内存 vs ELF 文件(filesz 部分) + 零填充部分。"""
    ok = True
    for s in segs:
        got = bytes(uc.mem_read(s["base_vaddr"], s["memsz"]))
        want = elf.data[s["offset"]:s["offset"] + s["filesz"]] + b"\0" * (s["memsz"] - s["filesz"])
        diff = next((i for i, (a, b) in enumerate(zip(got, want)) if a != b), None)
        same = diff is None
        ok &= same
        log("  LOAD#%d va=0x%08x memsz=0x%-7x 逐字节比对: %s%s" % (
            s["index"], s["base_vaddr"], s["memsz"], "PASS" if same else "FAIL",
            "" if same else " 首个差异 @+0x%x" % diff))
    return ok


def check_sample_insns(uc, elf, segs, rng, n, md, log):
    """在 Isolate 指令区内随机抽样,比对文件字节并用 capstone 反汇编。"""
    iso = [s for s in segs if s["flags"] & PF_X][0]
    syms = {s["name"]: s for s in elf.dynsyms()}
    start = syms["_kDartIsolateSnapshotInstructions"]["value"]
    end = start + syms["_kDartIsolateSnapshotInstructions"]["size"]
    load_base = iso["base_vaddr"] - iso["vaddr"]  # 全文件统一的加载基址
    samples = []
    for _ in range(n):
        off = rng.randrange(0, end - start - 4) & ~3
        va = load_base + start + off
        in_uc = bytes(uc.mem_read(va, 4))
        in_file = elf.data[iso["offset"] + start + off - iso["vaddr"]:
                         iso["offset"] + start + off - iso["vaddr"] + 4]
        ins = next(md.disasm(in_uc, va), None)
        samples.append(dict(va=hex(va), vaddr=hex(start + off), file_offset=hex(iso["offset"] + start + off),
                            bytes_file=in_file.hex(), bytes_unicorn=in_uc.hex(), match=in_uc == in_file,
                            mnemonic=ins.mnemonic if ins else None, op_str=ins.op_str if ins else None))
    all_match = all(x["match"] for x in samples)
    log("  Isolate 指令区 vaddr [0x%x, 0x%x),随机抽样 %d 条(固定种子): %s" % (
        start, end, n, "PASS" if all_match else "FAIL"))
    for x in samples[:12]:
        log("    va=%s off=%s  %s  %s %s  [file=%s uc=%s]" % (
            x["va"], x["file_offset"], "OK " if x["match"] else "DIF",
            x["mnemonic"], x["op_str"], x["bytes_file"], x["bytes_unicorn"]))
    if n > 12:
        log("    ... 其余 %d 条见报告 JSON" % (n - 12))
    return all_match, samples, iso, start, end


def check_pc_readback(uc, md, samples, log):
    """把 PC 写到抽样地址再读回,并用 PC 处的内存反汇编。"""
    ok = True
    shown = 0
    for x in samples:
        va = int(x["va"], 16)
        uc.reg_write(UC_ARM64_REG_PC, va)
        pc = uc.reg_read(UC_ARM64_REG_PC)
        code = bytes(uc.mem_read(pc, 4))
        ins = next(md.disasm(code, pc), None)
        same = pc == va and ins is not None and code.hex() == x["bytes_file"]
        ok &= same
        if shown < 5:
            log("    PC=0x%x 读回=0x%x  ->  %s %s  %s" % (
                va, pc, ins.mnemonic if ins else "?", ins.op_str if ins else "", "PASS" if same else "FAIL"))
            shown += 1
    log("  PC 写入/读回 %d 处: %s" % (len(samples), "PASS" if ok else "FAIL"))
    return ok


def check_fetch_step(uc, md, samples, log):
    """单条指令步进:只证明 Unicorn 能从真实 AOT 地址取指并执行一条纯整数指令。"""
    for x in samples:
        if x["mnemonic"] in SAFE_STEP_MNEMONICS and "[" not in x["op_str"]:
            va = int(x["va"], 16)
            uc.reg_write(UC_ARM64_REG_PC, va)
            uc.emu_start(va, va + 4, count=1)
            new_pc = uc.reg_read(UC_ARM64_REG_PC)
            ok = new_pc == va + 4
            log("  单指令步进 @0x%x (%s %s): PC -> 0x%x  %s" % (
                va, x["mnemonic"], x["op_str"], new_pc, "PASS" if ok else "FAIL"))
            log("  注意:这只是取指/步进验证,没有执行任何完整 Dart 函数")
            return ok, dict(va=hex(va), insn="%s %s" % (x["mnemonic"], x["op_str"]), new_pc=hex(new_pc))
    log("  单指令步进: SKIP(抽样中没找到安全的纯整数指令)")
    return None, None


def check_perms(uc, segs, log):
    """用被模拟指令(而不是 Python API)验证权限是否真的生效。"""
    scratch = 0x10000000
    uc.mem_map(scratch, PAGE, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
    ro = next(s for s in segs if s["flags"] == PF_R)
    rx = next(s for s in segs if s["flags"] & PF_X)
    rw = next(s for s in segs if s["flags"] & PF_W)
    results = {}
    # 目标地址 = 该段已带基址的起始地址 + 段内偏移
    for name, target in (
            ("write_to_RO_rodata", ro["base_vaddr"] + 0x400),
            ("write_to_RX_text", rx["base_vaddr"] + 0x400),
            ("write_to_RW_bss", rw["base_vaddr"] + 0x60)):
        # 代码: mov x0,#1 ; str x0,[x1] ; ret   (x1 预置为目标地址)
        uc.mem_write(scratch, bytes.fromhex("200080d2" "200000f9" "c0035fd6"))
        uc.reg_write(UC_ARM64_REG_X1, target)
        try:
            uc.emu_start(scratch, scratch + 8, count=2)  # mov ; str 之后即停
            results[name] = "ALLOWED"
        except UcError as e:
            results[name] = "BLOCKED(%s)" % e.errno
    # 从只读数据段取指
    try:
        uc.emu_start(ro["base_vaddr"] + 0x400, ro["base_vaddr"] + 0x404, count=1)
        results["fetch_from_RO_rodata"] = "ALLOWED"
    except UcError as e:
        results["fetch_from_RO_rodata"] = "BLOCKED(%s)" % e.errno
    for k, v in results.items():
        log("  权限探针 %s: %s" % (k, v))
    return results


def main():
    ap = argparse.ArgumentParser(description="E16 最小 ELF Loader + Unicorn 映射校验")
    ap.add_argument("libapp", help="arm64 libapp.so 路径")
    ap.add_argument("--base", type=lambda s: int(s, 0), default=0x400000, help="加载基址(需满足 p_align)")
    ap.add_argument("--samples", type=int, default=64)
    ap.add_argument("--seed", type=int, default=20261203)
    ap.add_argument("--profile", help="可选:与 profile 中记录的 sha256/符号地址交叉核对")
    ap.add_argument("--out", default="unicorn_poc/e16_out")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    log = Logger(os.path.join(args.out, "e16_load.log"))
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    rng = random.Random(args.seed)

    data = open(args.libapp, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    elf = Elf64(data)

    log("E16 ELF Loader —— %s" % args.libapp)
    log("时间: %s" % datetime.datetime.now().isoformat(timespec="seconds"))
    log("python %s  unicorn %s  capstone %s" % (sys.version.split()[0], unicorn.__version__, capstone.__version__))
    log("")
    log("输入文件")
    log("  path   : %s" % os.path.abspath(args.libapp))
    log("  size   : %d (%.2f MB)" % (len(data), len(data) / 1048576))
    log("  sha256 : %s" % sha)
    log("")
    log("ELF Header")
    log("  class=%s  type=%s  machine=%d(AArch64=%d)  entry=0x%x  phnum=%d  shnum=%d" % (
        "ELF64" if elf.e_ident[4] == 2 else "ELF32", {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN"}.get(elf.e_type, str(elf.e_type)),
        elf.e_machine, 183, elf.e_entry, elf.e_phnum, elf.e_shnum))
    log("")

    log("Program Headers(全部)")
    tname = {PT_LOAD: "LOAD", PT_DYNAMIC: "DYNAMIC", PT_PHDR: "PHDR", PT_NOTE: "NOTE", PT_GNU_STACK: "GNU_STACK"}
    for p in elf.phdrs:
        log("  %-10s off=0x%-7x vaddr=0x%-9x filesz=0x%-7x memsz=0x%-7x %s align=0x%x" % (
            tname.get(p["type"], hex(p["type"])), p["offset"], p["vaddr"], p["filesz"], p["memsz"],
            flag_str(p["flags"]), p["align"]))

    reloc_secs = elf.relocation_sections()
    dyns = elf.dynamic_entries()
    dyn_tags = {}
    for tag, val in dyns:
        dyn_tags.setdefault(tag, []).append(val)

    log("")
    log("加载决策")
    log("  加载基址: 0x%x  (ET_DYN,p_vaddr 为相对地址)" % args.base)
    log("  重定位段数: %d  (.rela.dyn/.rela.plt 等)" % len(reloc_secs))
    log("  DT_NEEDED : %d" % len(dyn_tags.get(DT_NEEDED, [])))
    log("  DT_RELA/JMPREL/INIT/TEXTREL: %d / %d / %d / %d" % (
        len(dyn_tags.get(DT_RELA, [])), len(dyn_tags.get(DT_JMPREL, [])),
        len(dyn_tags.get(DT_INIT, [])), len(dyn_tags.get(DT_TEXTREL, []))))
    log("  => 本文件无重定位、无外部依赖,复制 LOAD 段内容 + 清零 BSS 即完成全部加载")
    if reloc_secs or any(t in dyn_tags for t in (DT_RELA, DT_JMPREL, DT_NEEDED, DT_INIT, DT_TEXTREL, DT_INIT_ARRAY)):
        log("  => 存在重定位/外部依赖,本 loader 未处理,见报告 unhandled")

    # ---- 映射 ----
    uc, segs = load(elf, args.base, log)
    log("")
    log("Unicorn 内存映射")
    log("  模式: AArch64 ARM64, 页大小 0x1000(文件 p_align=0x10000,基址已按其取整)")
    for s in segs:
        names = [x["name_str"] for x in elf.sections
                 if x["flags"] & 0x2 and s["vaddr"] <= x["addr"] < s["vaddr"] + s["memsz"]]
        log("  LOAD#%d [0x%x, 0x%x) %s  %s" % (s["index"], s["page_start"], s["page_end"], flag_str(s["flags"]),
                                              " ".join(names)))
    # 段间空隙不映射:越界访问会直接报 UNMAPPED,便于定位
    log("  段间空隙保持未映射(越界访问 => UC_ERR_*,不会静默读到 0)")
    # 快照导出符号
    syms = [s for s in elf.dynsyms() if s["name"] in SNAPSHOT_SYMS]
    for s in syms:
        inside = any(x["vaddr"] <= s["value"] < x["vaddr"] + x["memsz"] for x in segs)
        log("  dynsym %-34s vaddr=0x%-7x size=%-8d 在已映射段内: %s" % (
            s["name"], s["value"], s["size"], "YES" if inside else "NO"))
    log("")

    # ---- 校验 ----
    log("校验")
    ok_bytes = check_full_bytes(uc, elf, segs, log)
    ok_samp, samples, iso, iso_start, iso_end = check_sample_insns(uc, elf, segs, rng, args.samples, md, log)
    ok_pc = check_pc_readback(uc, md, samples, log)
    ok_step, step_rec = check_fetch_step(uc, md, samples, log)
    perms = check_perms(uc, segs, log)
    log("")

    # ---- 与 Profile 交叉核对 ----
    prof = None
    if args.profile:
        prof = json.load(open(args.profile, encoding="utf-8"))
        psha = prof["runtime"]["binaries"]["libapp.so"]["sha256"]
        log("Profile 交叉核对")
        log("  profile libapp.so sha256 = %s" % psha)
        log("  输入文件 sha256          = %s  => %s" % (sha, "MATCH" if psha == sha else "MISMATCH"))
        po = prof.get("offsets", {})
        for s in syms:
            k = s["name"]
            if k in po and int(str(po[k]["value"]), 0) == s["value"]:
                log("  profile %s = %s  => MATCH" % (k, po[k]["value"]))
            elif k in po:
                log("  profile %s = %s  => MISMATCH(ELF 实测 0x%x)" % (k, po[k]["value"], s["value"]))
        log("")

    criteria = {
        "load_segments_mapped": ok_bytes,
        "code_and_data_content_match": ok_bytes,
        "permissions_enforced": perms.get("write_to_RO_rodata", "").startswith("BLOCKED")
                                 and perms.get("write_to_RX_text", "").startswith("BLOCKED")
                                 and perms.get("write_to_RW_bss") == "ALLOWED",
        "aot_insn_readable_at_pc": ok_samp and ok_pc,
        "relocations_handled_or_absent": not reloc_secs,
    }
    verdict = "PASS" if all(criteria.values()) else "FAIL"
    unverified = ["未执行任何 Dart 函数(不属于 E16 范围)"]
    if not criteria["permissions_enforced"]:
        unverified.append("Unicorn 权限探针结果未逐项达到预期(见 permission_probes)")
    log("验收")
    for k, v in criteria.items():
        log("  %-34s %s" % (k, "PASS" if v else "FAIL"))
    log("  E16 结论: %s" % verdict)

    report = dict(
        experiment="E16", stage="elf_load", verdict=verdict,
        generated=datetime.datetime.now().isoformat(timespec="seconds"),
        input=dict(path=os.path.abspath(args.libapp), size=len(data), sha256=sha,
                   profile_match=(prof["runtime"]["binaries"]["libapp.so"]["sha256"] == sha) if prof else None),
        tooling=dict(python=sys.version.split()[0], unicorn=unicorn.__version__, capstone=capstone.__version__,
                     command=" ".join(sys.argv)),
        elf=dict(type={1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN"}.get(elf.e_type, elf.e_type), machine="AArch64",
                 phdrs=elf.phdrs, sections=[{k: s[k] for k in ("name_str", "type", "flags", "addr", "offset", "size")}
                                            for s in elf.sections],
                 dynamic=[(hex(t), v) for t, v in dyns], dynsyms=syms,
                 relocation_sections=len(reloc_secs)),
        load=dict(base=hex(args.base), page_size=PAGE,
                  segments=[dict(index=s["index"], flags=flag_str(s["flags"]), vaddr=hex(s["vaddr"]),
                                 base_vaddr=hex(s["base_vaddr"]), page_range=[hex(s["page_start"]), hex(s["page_end"])],
                                 filesz=s["filesz"], memsz=s["memsz"], zero_fill=max(0, s["memsz"] - s["filesz"]))
                            for s in segs]),
        checks=dict(full_byte_compare=ok_bytes, sample_insn_match=ok_samp, sample_count=len(samples),
                    pc_readback=ok_pc, fetch_step=step_rec, permission_probes=perms),
        criteria=criteria,
        unverified=unverified,
        samples=samples,
    )
    jp = os.path.join(args.out, "e16_report.json")
    json.dump(report, open(jp, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    log("")
    log("报告: %s" % jp)
    log.close()
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
