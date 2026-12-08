#!/usr/bin/env python3
"""FAE (Flutter AOT Engine) —— 可复用的最小 Dart AOT 执行/调试内核。

把 E16/E19/E20/E21/E22/E23 验证过的地基收拢成四块：
  AotLoader      : 加载 libapp.so 到 Unicorn（复用 E16 的 ELF 映射）
  RuntimeContext : PP / THR / dispatch / heap / Dart SP 最小运行时
  Debugger       : 断点、单步、寄存器/内存查看、执行 Trace
  ObjectViewer   : 从寄存器地址解析 Dart String（cid 94/95）

严格边界：
- 这是 ARM64 机器码级调试，不是 Dart 源码级变量。
- PP/dispatch 表内容仍由调用方显式提供（真机快照反序列化尚未实现）。
- 不修改 faee_host.c 基线。
"""
from __future__ import annotations
import json
import os
import re
import struct
import sys

import capstone
from unicorn import arm64_const as AC
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UcError, UC_HOOK_CODE

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e16_elf_loader import Elf64, load  # noqa: E402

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

REGS = {("x%d" % i): getattr(AC, "UC_ARM64_REG_X%d" % i) for i in range(0, 31)}
REGS["pc"] = AC.UC_ARM64_REG_PC
SNAP_NAMES = ["x0", "x1", "x2", "x3", "x15", "x21", "x22", "x26", "x27", "x29", "x30", "pc"]


def _nop_log(msg):
    pass


class AotLoader:
    """加载 libapp.so；保留 E16 的 PT_LOAD 映射能力。"""

    def __init__(self, path, base=LOAD_BASE, log=_nop_log):
        self.path = path
        self.data = open(path, "rb").read()
        self.elf = Elf64(self.data)
        self.base = base
        self.log = log
        self.segments = None

    def load_into(self, uc):
        uc, segs = load(self.elf, self.base, self.log)
        self.segments = segs
        return uc

    def addr(self, vaddr):
        return self.base + vaddr

    def vaddr(self, addr):
        return addr - self.base


class RuntimeContext:
    """目标函数执行所需的最小运行时状态（不做完整 Dart VM）。"""

    def __init__(self, engine):
        self.engine = engine
        self.uc = engine.uc
        self.heap_next = HEAP + 0x10000
        self.reset_state()

    def reset_state(self):
        uc = self.uc
        for base, size in ((STACK_TOP - STACK_SIZE, STACK_SIZE), (PARK, 0x1000),
                           (THR, THR_SIZE), (DISPATCH, DISPATCH_SIZE),
                           (PP_BASE, PP_SIZE), (HEAP, HEAP_SIZE)):
            uc.mem_map(base, size)
        uc.mem_write(THR + 0x48, struct.pack("<Q", 0))  # 栈阈值，快路径
        for name, r in REGS.items():
            if name == "pc":
                continue
            uc.reg_write(r, 0xA000 + int(name[1:]))
        uc.reg_write(AC.UC_ARM64_REG_X15, STACK_INIT)   # Dart SP
        uc.reg_write(AC.UC_ARM64_REG_X21, DISPATCH)     # dispatch table
        uc.reg_write(AC.UC_ARM64_REG_X22, 0x22000001)   # NULL sentinel
        uc.reg_write(AC.UC_ARM64_REG_X26, THR)          # THR
        uc.reg_write(AC.UC_ARM64_REG_X27, PP_BASE)      # PP
        uc.reg_write(AC.UC_ARM64_REG_X28, HEAP)         # heap base
        uc.reg_write(AC.UC_ARM64_REG_X30, PARK)         # LR 停靠页
        self.heap_next = HEAP + 0x10000

    def set_dispatch(self, index, target_vaddr):
        entry = DISPATCH + index * 8
        if not (DISPATCH <= entry < DISPATCH + DISPATCH_SIZE - 8):
            raise ValueError("dispatch index 越界: 0x%x" % index)
        self.uc.mem_write(entry, struct.pack("<Q", self.engine.loader.addr(target_vaddr)))

    def set_pp(self, offset, value):
        self.uc.mem_write(PP_BASE + offset, struct.pack("<Q", value))

    def set_arg_slot(self, index, value):
        """通过初始栈帧传参；进入时 [x29+0x10] == [STACK_INIT]。"""
        self.uc.mem_write(STACK_INIT + index * 0x10, struct.pack("<Q", value))

    def alloc_object(self, slots):
        """把 {slot_index: uint32} 原样写入堆；返回 tagged 指针。"""
        obj = self.heap_next
        for off, val in sorted(slots.items()):
            self.uc.mem_write(obj + off * 4, struct.pack("<I", val & 0xFFFFFFFF))
        self.heap_next += 0x100
        return obj | 1


class Debugger:
    """断点 / 单步 / 寄存器与内存查看 / Trace。"""

    def __init__(self, engine):
        self.engine = engine
        self.uc = engine.uc
        self.breakpoints = {}
        self.hits = {}
        self.trace = []
        self.inst_trace = []
        self.call_trace = []
        self.trace_enabled = False
        self.error = None
        self.suppress = set()
        self.hook = None
        self.md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

    def install(self, breakpoints=None):
        self.breakpoints = dict(breakpoints or {})
        self.hits = {va: [] for va in self.breakpoints}
        self.trace = []
        self.inst_trace = []
        self.call_trace = []
        self.error = None
        self.suppress = set()
        if self.hook is not None:
            self.uc.hook_del(self.hook)
        self.hook = self.uc.hook_add(UC_HOOK_CODE, self._on_code)

    def enable_trace(self, enabled=True):
        """开启逐指令 Trace 与调用记录（会影响速度）。"""
        self.trace_enabled = bool(enabled)

    def uninstall(self):
        if self.hook is not None:
            self.uc.hook_del(self.hook)
            self.hook = None

    def snapshot(self):
        out = {}
        for n in SNAP_NAMES:
            out[n] = self.uc.reg_read(REGS[n])
        out["pc"] = self.engine.loader.vaddr(out["pc"])
        return out

    @staticmethod
    def _cond_match(cond, snap):
        """条件断点只支持简单表达式：x0==0x2 / x29>0x1000 / x1!=x2。"""
        if not cond:
            return True
        m = re.fullmatch(r"\s*(x\d+|pc)\s*(==|!=|<=|>=|<|>)\s*(0x[0-9a-fA-F]+|\d+|x\d+|pc)\s*", cond)
        if not m:
            raise ValueError("不支持的条件表达式: %s" % cond)
        left, op, right = m.groups()
        a = snap[left]
        b = int(right, 0) if right.startswith("0x") or right.isdigit() else snap[right]
        return {"==": a == b, "!=": a != b, "<=": a <= b,
                ">=": a >= b, "<": a < b, ">": a > b}[op]

    def _on_code(self, uc, addr, size, ud):
        va = self.engine.loader.vaddr(addr)
        if self.trace_enabled:
            snap = self.snapshot()
            rec = {"va": hex(va), "x0": hex(snap["x0"]), "x15": hex(snap["x15"]),
                   "x29": hex(snap["x29"]), "x30": hex(snap["x30"])}
            self.inst_trace.append(rec)
            code = bytes(uc.mem_read(addr, 4))
            ins = next(self.md.disasm(code, addr), None)
            if ins and ins.mnemonic in ("bl", "blr"):
                m = re.match(r"#0x([0-9a-fA-F]+)", ins.op_str)
                target = int(m.group(1), 16) if m else None
                self.call_trace.append({
                    "site": hex(va), "kind": ins.mnemonic, "operand": ins.op_str,
                    "target": hex(self.engine.loader.vaddr(target)) if target is not None else None,
                })
        if va in self.suppress:
            self.suppress.discard(va)
            return
        spec = self.breakpoints.get(va)
        if spec is None:
            return
        label = spec if isinstance(spec, str) else spec.get("label", "bp")
        cond = None if isinstance(spec, str) else spec.get("cond")
        snap = self.snapshot()
        if not self._cond_match(cond, snap):
            return
        snap["pc"] = va
        self.hits[va].append(snap)
        self.trace.append({"bp": label, "va": hex(va), "regs": snap, "cond": cond})
        self.suppress.add(va)
        uc.emu_stop()

    def pause(self):
        """主动暂停当前 emulation（供外部交互循环使用）。"""
        self.uc.emu_stop()

    def stepi(self):
        """执行一条 ARM64 指令。"""
        self.error = None
        pc = self.uc.reg_read(AC.UC_ARM64_REG_PC)
        try:
            self.uc.emu_start(pc, PARK, count=1)
        except UcError as e:
            self.error = str(e)
            return False
        return self.uc.reg_read(AC.UC_ARM64_REG_PC) != PARK

    def continue_run(self, max_insns=100000, max_bp_hits=100):
        """继续到下一个断点或返回；返回 (stopped, reason)。"""
        if self.error:
            return False, "error"
        hits_before = sum(len(v) for v in self.hits.values())
        for _ in range(max_bp_hits):
            pc = self.uc.reg_read(AC.UC_ARM64_REG_PC)
            if pc == PARK:
                return False, "returned"
            try:
                self.uc.emu_start(pc, PARK, count=max_insns)
            except UcError as e:
                self.error = str(e)
                return False, "error"
            now = sum(len(v) for v in self.hits.values())
            if now > hits_before:
                return True, "breakpoint"
            if self.uc.reg_read(AC.UC_ARM64_REG_PC) == PARK:
                return False, "returned"
        return False, "max_bp_hits"

    def reg(self, name):
        if name not in REGS:
            raise ValueError("未知寄存器: %s" % name)
        return self.uc.reg_read(REGS[name])

    def set_reg(self, name, value):
        if name not in REGS:
            raise ValueError("未知寄存器: %s" % name)
        self.uc.reg_write(REGS[name], value)

    def read_mem(self, addr, size):
        return bytes(self.uc.mem_read(addr, size))

    def write_mem(self, addr, data):
        self.uc.mem_write(addr, data)


class ObjectViewer:
    """按实测 AOT 布局解析 Dart 对象；目前支持 String cid 94/95。"""

    def __init__(self, engine):
        self.engine = engine

    @staticmethod
    def untag(tagged):
        return tagged & ~1

    def cid(self, tagged):
        raw = self.engine.uc.mem_read(self.untag(tagged), 8)
        return (int.from_bytes(bytes(raw[:4]), "little") >> 12) & 0xFFFFF

    def inspect(self, tagged):
        addr = self.untag(tagged)
        cid = self.cid(tagged)
        base = {"address": hex(addr), "tagged": hex(tagged), "cid": cid}
        if cid in (94, 95):
            header = int.from_bytes(self.engine.uc.mem_read(addr, 4), "little")
            length = int.from_bytes(self.engine.uc.mem_read(addr + 8, 4), "little") >> 1
            if length < 0 or length > 4096:
                return dict(base, type="String?", error="bad length", length=length)
            nwords = (length + 3) // 4 if cid == 94 else (length * 2 + 3) // 4
            raw = bytes(self.engine.uc.mem_read(addr + 16, nwords * 4))
            try:
                value = raw[:length].decode("ascii") if cid == 94 else raw[:length * 2].decode("utf-16le")
            except UnicodeDecodeError as e:
                return dict(base, type="String", error=str(e), length=length)
            return dict(base, type="OneByteString" if cid == 94 else "TwoByteString",
                        length=length, value=value, header=hex(header))
        return dict(base, type="Unknown", note="仅实现 cid 94/95 String")


class Engine:
    def __init__(self, so_path, base=LOAD_BASE, log=_nop_log):
        self.loader = AotLoader(so_path, base, log)
        # e16_elf_loader.load() 自行创建 Uc；以其返回的实例为准。
        self.uc = self.loader.load_into(None)
        self.context = RuntimeContext(self)
        self.debugger = Debugger(self)
        self.viewer = ObjectViewer(self)

    def reset(self):
        self.uc = self.loader.load_into(None)
        self.context = RuntimeContext(self)
        self.debugger = Debugger(self)
        self.viewer = ObjectViewer(self)

    def save_context(self):
        """保存可恢复的运行时上下文（栈/THR/dispatch/PP/heap + 寄存器）。"""
        regions = [
            (STACK_TOP - STACK_SIZE, STACK_SIZE), (THR, THR_SIZE),
            (DISPATCH, DISPATCH_SIZE), (PP_BASE, PP_SIZE), (HEAP, HEAP_SIZE),
        ]
        return {
            "regs": {n: self.uc.reg_read(r) for n, r in REGS.items()},
            "mem": {hex(base): bytes(self.uc.mem_read(base, size)).hex() for base, size in regions},
        }

    def restore_context(self, snap):
        for k, v in snap["mem"].items():
            self.uc.mem_write(int(k, 16), bytes.fromhex(v))
        for n, value in snap["regs"].items():
            self.uc.reg_write(REGS[n], value)

    def call(self, entry_vaddr, breakpoints=None, max_insns=100000, max_bp_hits=100):
        """从入口调用；使用 PARK 作为返回停靠点，停在首个断点。"""
        self.debugger.install(breakpoints)
        self.uc.reg_write(AC.UC_ARM64_REG_PC, self.loader.addr(entry_vaddr))
        stopped, reason = self.debugger.continue_run(max_insns, max_bp_hits)
        pc = self.uc.reg_read(AC.UC_ARM64_REG_PC)
        return {
            "entry": hex(entry_vaddr), "reason": reason, "stopped": stopped,
            "x0": hex(self.uc.reg_read(AC.UC_ARM64_REG_X0)),
            "pc": hex(self.loader.vaddr(pc)),
            "error": self.debugger.error,
            "trace": self.debugger.trace,
        }

    def run_to_return(self, max_insns=100000):
        """从当前 PC 继续，穿过所有断点直到返回 PARK。"""
        for _ in range(20):
            stopped, reason = self.debugger.continue_run(max_insns)
            if not stopped:
                return reason
        return "max_sessions"


def demo_identity_hashcode(so_path, e21_path=None):
    """用 E23 的 identityHashCode 验证引擎（不依赖设备）。"""
    en = Engine(so_path)
    ctx = en.context
    if e21_path and os.path.exists(e21_path):
        e21 = json.load(open(e21_path, encoding="utf-8"))
        slots = {int(k): (int(v, 16) if isinstance(v, str) else int(v))
                 for k, v in e21["cases"][0]["dump"]["slots"].items()}
    else:
        # 最小 OneByteString 演示对象（cid=94, len=3, "abc"）
        slots = {0: (94 << 12) | 0x123, 2: 6, 4: 0x63626100}
    obj = ctx.alloc_object(slots)
    ctx.set_arg_slot(0, obj)
    ctx.set_dispatch(94 + 0x592C, 0x692E84)
    bps = {0x23E0D8: "entry", 0x23E080: "inner", 0x692E84: "dispatch_target"}
    result = en.call(0x23E0D8, bps)
    # 交互式调试能力验证：先单步一条，再继续到返回。
    step_ok = en.debugger.stepi()
    result["stepi"] = {"ok": step_ok, "pc": hex(en.debugger.reg("pc")),
                       "x15": hex(en.debugger.reg("x15"))}
    result["run_reason"] = en.run_to_return()
    result["x0"] = hex(en.debugger.reg("x0"))
    result["pc"] = hex(en.debugger.reg("pc"))
    result["error"] = en.debugger.error
    result["object"] = en.viewer.inspect(obj)
    result["checks"] = {
        "object_viewer": result["object"].get("value") == "FAEE-E21-object",
        "three_breakpoints_hit": all(len(en.debugger.hits[v]) >= 1 for v in bps),
        "single_step_advanced_pc": step_ok and result["stepi"]["pc"] != "0x23e0d8",
        "returned_to_park": result["run_reason"] == "returned",
        "return_value_is_2": result["x0"] == "0x2",
    }
    result["passed"] = all(result["checks"].values())
    return result


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="FAE 引擎自测：identityHashCode")
    ap.add_argument("libapp")
    ap.add_argument("--e21", default="unicorn_poc/e21_out/e21_report.json")
    ap.add_argument("--out", default="unicorn_poc/fae_engine_out")
    args = ap.parse_args()
    r = demo_identity_hashcode(args.libapp, args.e21)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "engine_selftest.json"), "w", encoding="utf-8") as f:
        json.dump(r, f, ensure_ascii=False, indent=2)
    print(json.dumps({k: v for k, v in r.items() if k != "trace"}, ensure_ascii=False, indent=2))
