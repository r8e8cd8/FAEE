#!/usr/bin/env python3
"""P0: 从 BilldDesk 静态分析中产出目标函数依赖清单 target_function.json.

输入：libapp.so + 已保存的 e10sig/e9closure 证据。
输出：flutter-aot-inspector/target_function.json。

边界：设备离线时只能确认 e9closure 已记录的名字↔入口绑定；
新函数入口不能靠静态形态猜测（E17 已证伪过一次）。
"""
from __future__ import annotations

from pathlib import Path as _Path
_ROOT = _Path(__file__).resolve().parents[1]
import argparse
import hashlib
import json
import os
import re
import sys

import capstone
from capstone import arm64_const as A64C

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, PT_LOAD  # noqa: E402

PF_X = 1

# 来自 实验记录.md 的 e9closure 真机绑定（4 次取样 fn 恒定、vaddr 一致）
E9_BINDINGS = {
    "max": {"fn": "fn00384141", "vaddr": "0x2c54f0", "lib": "?"},
    "identical": {"fn": "fn0038af41", "vaddr": "0x336680", "lib": "?"},
    "main": {"fn": "fn003d1ac1", "vaddr": "0x6ba69c", "lib": "Rbi"},
    "identityHashCode": {"fn": "fn00374b01", "vaddr": "0x23e0d8", "lib": "?"},
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Analyzer:
    def __init__(self, so_path):
        self.data = open(so_path, "rb").read()
        self.elf = Elf64(self.data)
        self.md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        self.text = [p for p in self.elf.phdrs if p["type"] == PT_LOAD and p["flags"] & PF_X]

    def off(self, va):
        for p in self.elf.phdrs:
            if p["type"] == PT_LOAD and p["vaddr"] <= va < p["vaddr"] + p["filesz"]:
                return p["offset"] + va - p["vaddr"]
        raise ValueError("vaddr 不在 PT_LOAD 内: 0x%x" % va)

    def in_text(self, va):
        return any(p["vaddr"] <= va < p["vaddr"] + p["filesz"] for p in self.text)

    def insns(self, va, max_bytes=0x4000):
        """线性反汇编到第一个 ret；返回 (指令列表, 是否遇到 ret)。"""
        out = []
        off = self.off(va)
        for i in self.md.disasm(self.data[off:off + max_bytes], va):
            out.append(i)
            if i.mnemonic == "ret":
                return out, True
        return out, False

    def summarize(self, va, label):
        insns, ended = self.insns(va)
        calls, pp_offsets, thr_offsets, dispatch_sites, mem_ops = [], set(), set(), [], []
        for i in insns:
            op = i.op_str
            if i.mnemonic in ("bl", "blr", "br"):
                m = re.match(r"#0x([0-9a-fA-F]+)", op)
                target = int(m.group(1), 16) if m else None
                calls.append({
                    "site": hex(i.address), "kind": i.mnemonic, "operand": op,
                    "target": hex(target) if target is not None else None,
                    "target_in_text": self.in_text(target) if target is not None else None,
                })
            m = re.search(r"\[x27, #0x([0-9a-fA-F]+)\]", op)
            if m:
                pp_offsets.add("0x" + m.group(1))
            m = re.search(r"\[x26, #0x([0-9a-fA-F]+)\]", op)
            if m:
                thr_offsets.add("0x" + m.group(1))
            if "ldr" in i.mnemonic and "[x21, x30" in op:
                dispatch_sites.append(hex(i.address))
            if i.mnemonic.startswith(("ldr", "str", "ldur", "stur", "ldp", "stp")):
                mem_ops.append({"site": hex(i.address), "op": i.mnemonic + " " + op})
        return {
            "label": label,
            "entry": hex(va),
            "end": hex(insns[-1].address + insns[-1].size) if insns else None,
            "span_bytes": (insns[-1].address + insns[-1].size - va) if insns else 0,
            "insn_count": len(insns),
            "terminated_with_ret": ended,
            "calls": calls,
            "unique_call_targets": sorted(set(c["target"] for c in calls if c["target"])),
            "pp_offsets": sorted(pp_offsets, key=lambda x: int(x, 16)),
            "thr_offsets": sorted(thr_offsets, key=lambda x: int(x, 16)),
            "dispatch_sites": dispatch_sites,
            "memory_ops": mem_ops,
            "disassembly": ["%x: %s %s" % (i.address, i.mnemonic, i.op_str) for i in insns],
        }


def e10sig_signature(log_path, name):
    if not log_path or not os.path.exists(log_path):
        return None
    for line in open(log_path, encoding="utf-8", errors="replace"):
        if line.startswith("[E10.1]") and re.search(r"\s%s\s+" % re.escape(name), line):
            parts = line.strip().split()
            # [E10.1] name tparam impl fixed opt named VALUE ntype ptcid prag lib
            if len(parts) >= 12:
                return {
                    "name": parts[1], "tparam": int(parts[2]), "implicit": int(parts[3]),
                    "fixed": int(parts[4]), "optional": int(parts[5]), "named": int(parts[6]),
                    "value_params": int(parts[7]), "n_param_types": int(parts[8]),
                    "ptcid": int(parts[9]), "lib": parts[-1],
                    "raw": line.strip(),
                }
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--so", default=str(_ROOT / "analysis/billd/lib/arm64-v8a/libapp.so"))
    ap.add_argument("--e10sig", default=str(_ROOT / "analysis/billd_e10sig.log"))
    ap.add_argument("--profile", default=str(_ROOT / "flutter-aot-inspector/profiles/billd-arm64.json"))
    ap.add_argument("--out", default=str(_ROOT / "flutter-aot-inspector/target_function.json"))
    args = ap.parse_args()
    an = Analyzer(args.so)
    profile = json.load(open(args.profile, encoding="utf-8")) if os.path.exists(args.profile) else {}

    wrapper = an.summarize(0x6ba69c, "main wrapper (Dart_Invoke 入口)")
    body_target = next((c["target"] for c in wrapper["calls"] if c["target"]), None)
    body = an.summarize(int(body_target, 16), "main body (wrapper 唯一 bl 目标)") if body_target else None

    result = {
        "schema": "FAEE.target_function/v1",
        "generated": "2026-12-03",
        "project": "Flutter AOT Emulator & Debugger",
        "phase": "P0 - 选定真实目标函数",
        "status": "completed_static_only",
        "device_online": False,
        "app": {
            "name": "BilldDesk", "version": "v0.659.0", "package": "com.billd.desk",
            "abi": "arm64-v8a", "dart_sdk": "3.10.8",
            "libapp_sha256": sha256(args.so),
            "engine_revision": profile.get("engine_revision") or profile.get("engine"),
        },
        "evidence": [
            "真机 e9closure：main=fn003d1ac1@0x6ba69c，lib=Rbi（实验记录.md 1923 行）",
            "真机 e10sig：172 个闭包签名，main 1 固定参数（analysis/billd_e10sig.log）",
            "静态反汇编：wrapper 0x6ba69c..0x6ba6c0，唯一 bl 到 0x7bf780",
        ],
        "selection": {
            "chosen": "main",
            "why": "BilldDesk 自有库 Rbi 中唯一有真机名字↔入口绑定的函数；绑定经 4 次取样恒定，符合 E17 教训（名字绑定不靠静态猜测）",
            "tradeoff": "main body 803 条指令、数十个 bl，依赖面大，不是最短路径；但入口可证，适合先建依赖清单，后续设备在线可换成更小的业务闭包",
            "rejected": [
                {"name": "Awf", "lib": "Bdi", "reason": "签名简单（0 implicit+1 fixed）但设备离线，无真机入口绑定；静态猜测被 E17 证伪，不能用作首目标"},
                {"name": "identityHashCode", "reason": "dart:core 函数，E23 已验证机制，但不是 App 私有业务函数"},
                {"name": "max", "reason": "真机绑定存在但语义是 dart:core max 类，非业务函数"},
            ],
        },
        "signature": e10sig_signature(args.e10sig, "main"),
        "calling_convention": {
            "dart_aot_arm64": {
                "x15": "SP", "x21": "dispatch table", "x26": "THR", "x27": "PP", "x22": "NULL sentinel",
            },
            "wrapper_observed": "stp x29,x30,[x15,#-0x10]! → mov x29,x15 → ldr x16,[x26,#0x48] 栈阈值检查 → bl body → mov x15,x29 → ldp → ret；wrapper 未读写参数寄存器，参数原样转发给 body",
            "args": "e10sig: implicit=1, fixed=1；参数在 wrapper 层不落地，具体寄存器/栈槽需从 body 的数据流继续确认",
            "return": "wrapper 返回 body 的 x0，未做二次加工",
        },
        "wrapper": wrapper,
        "body": body,
        "dependencies": {
            "pp_offsets": body["pp_offsets"] if body else [],
            "thr_offsets": sorted(set(wrapper["thr_offsets"] + (body["thr_offsets"] if body else [])), key=lambda x: int(x, 16)),
            "dispatch_sites": body["dispatch_sites"] if body else [],
            "call_targets_in_libapp": body["unique_call_targets"] if body else [],
            "external_calls": [c for c in (body["calls"] if body else []) if c["target_in_text"] is False],
            "object_fields": [
                {"site": "0x7bf7bc", "access": "ldr x0, [x26, #0x78]"},
                {"site": "0x7bf7c0", "access": "ldr x0, [x0, #0x15f0]"},
            ],
        },
        "next_steps": [
            "设备在线时重跑 e9closure，从 172 个去重 function 中筛小依赖业务闭包，替换首目标",
            "解析 main body 中 PP 偏移所指对象类型与引用链，建立 RuntimeContext",
            "对 wrapper+body 建立 Unicorn 调用入口，先验证 wrapper 调用链再攻 body",
        ],
        "limits": [
            "设备离线：本清单不能验证 main 的真实输入/输出与真机对照结果",
            "静态线性反汇编停在第一个 ret；body 内分支与间接调用未做完整控制流遍历",
            "PP/对象类型没有真机快照佐证，只有偏移与访问指令",
            "未验证 main 的同步语义；wrapper 是同步 bl/ret，body 内是否触发 async 调度未知",
        ],
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print("wrote", args.out)
    print("wrapper:", wrapper["insn_count"], "insns; body:", body["insn_count"] if body else "?")
    print("pp offsets:", len(result["dependencies"]["pp_offsets"]))
    print("call targets:", len(result["dependencies"]["call_targets_in_libapp"]))


if __name__ == "__main__":
    main()
