"""Unicorn 重放：让 libapp.so 里真实的 PP getter 机器码读出真机 dump 的对象（E22 工程化）。

真机堆地址不能直接用，对象被重定位到 Unicorn HEAP，数据 bytes 原样来自真机 dump。
PP getter 不写死地址：在 libapp.so 可执行段里按指令模式自动定位，再用一次
“写入值 == 读出值”的自检确认定位正确，失败即拒绝（不回退到猜测地址）。

依赖 unicorn（可选依赖，仅本模块需要）。
"""
from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

try:
    from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn import UC_PROT_NONE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
    from unicorn import arm64_const as AC
    HAVE_UNICORN = True
except ImportError:  # 本机未安装 unicorn 时，由 ReplayError 给出安装提示
    HAVE_UNICORN = False

from .elf_loader import Elf64, PF_X, load

LOAD_BASE = 0x400000
STACK_TOP = 0x30000000
STACK_SIZE = 0x100000
STACK_INIT = STACK_TOP - 0x1000
PARK = 0x20000000
PP_BASE = 0x24000000
HEAP = 0x22000000
HEAP_SIZE = 0x100000
OBJ_STRIDE = 0x10000          # 每个重定位对象占 64K，远大于单个 String 上限
MAX_OBJECTS = (HEAP_SIZE - OBJ_STRIDE) // OBJ_STRIDE

# 指令编码（AArch64，逐位推导，非魔数抄录）
#   add x0, x27, #imm, lsl #12 : sf=1 100010 sh=1 imm12 Rn=27 Rd=0
#   ldr x0, [x0, #off]         : 11 111 0 01 01 imm12(off/8) Rn=0 Rt=0
#   ret                        : x30
_ADD_X0_X27_LSL12 = 0x91400360
_LDR_X0_X0 = 0xF9400000
_MASK_SHIFTED_REG = 0xFFC003FF   # 只留 imm12，固定 sh/Rn/Rd
_RET = 0xD65F03C0


class ReplayError(RuntimeError):
    pass


def require_unicorn():
    if not HAVE_UNICORN:
        raise ReplayError(
            "未安装 unicorn（sandbox 重放阶段唯一的三方依赖）。"
            "安装：`python -m pip install unicorn`，建议 Python 3.10+"
        )


def locate_pp_getters(data: bytes, elf: Elf64) -> List[Tuple[int, int, int]]:
    """在可执行 LOAD 段内扫描 `x0 = *(uint64*)(x27 + slot)` 三指令模式。

    返回 [(vaddr, imm, off)]，按地址升序。x27 = PP（Dart AOT arm64 约定）。
    """
    hits: List[Tuple[int, int, int]] = []
    for p in elf.seg_by_type(1):
        if not (p["flags"] & PF_X):
            continue
        base, size = p["offset"], p["filesz"]
        for off in range(0, size - 12, 4):
            a, b, c = struct.unpack_from("<III", data, base + off)
            if c != _RET:
                continue
            if (a & _MASK_SHIFTED_REG) == _ADD_X0_X27_LSL12 and (b & _MASK_SHIFTED_REG) == _LDR_X0_X0:
                imm = (a >> 10) & 0xFFF
                o = ((b >> 10) & 0xFFF) * 8
                hits.append((p["vaddr"] + off, imm << 12, o))
    return hits


class Replayer:
    """一次加载 libapp.so，重放多份 dump。"""

    def __init__(self, data: bytes, log=None):
        require_unicorn()
        self.log = log or (lambda msg: None)
        self.elf = Elf64(data)
        self.uc, _ = load(self.elf, LOAD_BASE)
        self.uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE,
                        UC_PROT_READ | UC_PROT_WRITE)
        self.uc.mem_map(PARK, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.uc.mem_map(HEAP, HEAP_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.pp_size = 0x100000
        self.pp_mapped = False
        self.getter: Optional[Tuple[int, int, int]] = None

    def _map_pp(self, size: int):
        size = (size + 0xFFFF) & ~0xFFFF
        if size > self.pp_size or not self.pp_mapped:
            if self.pp_mapped:
                self.uc.mem_unmap(PP_BASE, self.pp_size)
            self.uc.mem_map(PP_BASE, size, UC_PROT_READ | UC_PROT_WRITE)
            self.pp_size, self.pp_mapped = size, True

    def select_getter(self, magic: int = 0x00000000DEADBEEF) -> Dict:
        """自动定位 PP getter 并自检：写入 magic 到槽位，getter 必须原样读出。"""
        hits = locate_pp_getters(self.elf.data, self.elf)
        if not hits:
            raise ReplayError(
                "libapp.so 内未找到 PP getter 指令模式"
                "(add x0,x27,#imm,lsl#12; ldr x0,[x0,#off]; ret)；"
                "该 App 的 AOT 代码生成形态未被验证，sandbox 重放不支持"
            )
        # 只试前若干个候选：命中即可，不保证第一个一定可执行（可能在指令中间）
        tried = []
        for va, imm, off in hits[:64]:
            slot = imm + off
            self._map_pp(slot + 0x1000)
            self.uc.mem_write(PP_BASE + slot, struct.pack("<Q", magic))
            try:
                x0 = self._run_getter(va)
            except UcError as e:
                tried.append(dict(vaddr=hex(va), error=str(e)))
                continue
            if x0 == magic:
                self.getter = (va, imm, off)
                info = dict(vaddr=hex(va), pp_offset=hex(slot), candidates=len(hits),
                            tried=tried, self_check="PASS")
                self.log("PP getter 定位 %s slot=0x%x (候选 %d 个)" % (hex(va), slot, len(hits)))
                return info
            tried.append(dict(vaddr=hex(va), got=hex(x0)))
        raise ReplayError("PP getter 候选自检全部失败: %s" % tried[:4])

    def _run_getter(self, va: int) -> int:
        for i in range(29):
            self.uc.reg_write(getattr(AC, "UC_ARM64_REG_X%d" % i), 0xA000 + i)
        self.uc.reg_write(AC.UC_ARM64_REG_X27, PP_BASE)
        self.uc.reg_write(AC.UC_ARM64_REG_X15, STACK_INIT)
        self.uc.reg_write(AC.UC_ARM64_REG_X30, PARK)
        self.uc.emu_start(LOAD_BASE + va, PARK, count=10000)
        return self.uc.reg_read(AC.UC_ARM64_REG_X0)

    def replay(self, slots: Dict[int, int], index: int, expected: str) -> Dict:
        """把一份 dump 的 slots 重定位到 HEAP，让真实 PP getter 读出并 decode 比对。"""
        if self.getter is None:
            raise ReplayError("select_getter 未成功，不能重放")
        if index >= MAX_OBJECTS:
            raise ReplayError("单次最多重放 %d 个对象" % MAX_OBJECTS)
        va, imm, off = self.getter
        obj = HEAP + OBJ_STRIDE * (index + 1)
        for k, v in slots.items():
            if k * 4 + 4 > OBJ_STRIDE - 0x100:
                raise ReplayError("对象过大: slot[%d]" % k)
            self.uc.mem_write(obj + k * 4, struct.pack("<I", v & 0xFFFFFFFF))
        tagged = obj | 1
        self.uc.mem_write(PP_BASE + imm + off, struct.pack("<Q", tagged))
        err = None
        try:
            x0 = self._run_getter(va)
        except UcError as e:
            x0, err = None, str(e)
        pc = self.uc.reg_read(AC.UC_ARM64_REG_PC)
        raw = bytes(self.uc.mem_read(obj, (max(slots) + 1) * 4))
        got = {i: struct.unpack("<I", raw[i * 4:i * 4 + 4])[0] for i in slots}
        checks = {
            "pp_getter_returned_tagged": x0 == tagged,
            "reached_park": pc == PARK,
            "no_error": err is None,
            "relocated_bytes_identical": got == slots,
        }
        from .decode import decode_string, normalize_truth
        dec = decode_string(got)
        checks["decoded_cid_supported"] = dec.get("cid") in (94, 95)
        checks["decoded_value_matches_truth"] = (
            dec.get("ok") and dec.get("value") == normalize_truth(expected, dec["cid"]))
        return dict(reloc_tagged=hex(tagged), pp_getter_x0=hex(x0) if x0 is not None else None,
                    decoded=dec, checks=checks, ok=all(checks.values()), error=err)
