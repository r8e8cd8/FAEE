"""真机 e21dump 日志解析 + 独立 decode（E21 的工程化版本）。

不调用 Dart API、不依赖 C 侧解码结果，只按 Dart AOT arm64 String 布局还原对象：
  +0x00 tags_   -> cid = (slot[0] >> 12) & 0xFFFFF
  +0x08 length_ -> SmI, slot[2] >> 1
  +0x10 data[]  -> slot[4..] 小端 32 位字
支持 OneByteString(cid=94, Latin-1)与 TwoByteString(cid=95, UTF-16LE)。
"""
from __future__ import annotations

import re
import struct
from typing import Dict, Optional

CID_ONE_BYTE_STRING = 94
CID_TWO_BYTE_STRING = 95
SUPPORTED_CIDS = (CID_ONE_BYTE_STRING, CID_TWO_BYTE_STRING)
# 与 stage 侧一致：对象数据区上限，超出视为布局不可信
MAX_UNITS = 4096
DEFAULT_PROBES = ["FAEE-sandbox-probe", "second-probe-42", "中文-unicode-42"]

_RE_SLOT = re.compile(r"\[E21DUMP\] slot\[(\d+)\]=0x([0-9a-fA-F]+)")
_RE_HEAD = re.compile(
    r"\[E21DUMP\] hb=0x([0-9a-fA-F]+) null=0x([0-9a-fA-F]+) "
    r"tagged=0x([0-9a-fA-F]+) untagged=0x([0-9a-fA-F]+) cid=(\d+)")
_RE_TRUTH = re.compile(r'\[E21DUMP\] truth="(.*)" len=(-?\d+)')
_RE_NSLOTS = re.compile(r"\[E21DUMP\] nslots=(\d+)")
_RE_FAIL = re.compile(r"\[E21DUMP-FAIL\] (.*)")


class DumpError(ValueError):
    """日志不是一份完整可用的 e21dump 输出。"""


def parse_dump(text: str, source: str = "") -> Dict:
    """解析一段 e21dump 输出。缺头或缺 slots 即抛 DumpError（不猜测补全）。"""
    m = _RE_HEAD.search(text)
    if not m:
        fail = _RE_FAIL.search(text)
        detail = fail.group(1).strip() if fail else "输出中没有 [E21DUMP] 头"
        raise DumpError(detail)
    slots = {}
    for sm in _RE_SLOT.finditer(text, m.end()):
        slots[int(sm.group(1))] = int(sm.group(2), 16)
    if not slots:
        raise DumpError("输出中没有 [E21DUMP] slot 行")
    truth = _RE_TRUTH.search(text, m.end())
    nslots = _RE_NSLOTS.search(text, m.end())
    expect = int(nslots.group(1)) if nslots else None
    if expect is not None and max(slots) + 1 != expect:
        raise DumpError(f"slot 行数不符: nslots={expect}, 实际到 slot[{max(slots)}]")
    hb, nul, tagged, untagged, cid = m.groups()
    return dict(
        source=source,
        hb=hb, null=nul, tagged=tagged, untagged=untagged, dump_cid=int(cid),
        truth=truth.group(1) if truth else None,
        truth_len=int(truth.group(2)) if truth else None,
        nslots=expect,
        slots=slots,
    )


def decode_string(slots: Dict[int, int]) -> Dict:
    """按 AOT 布局独立 decode 一个 String 对象。失败返回 ok=False + error。"""
    if 0 not in slots or 2 not in slots:
        return dict(ok=False, error="missing header/length slot")
    header = slots[0]
    cid = (header >> 12) & 0xFFFFF
    if cid not in SUPPORTED_CIDS:
        return dict(ok=False, error="unsupported cid %d" % cid, cid=cid)
    length = struct.unpack("<i", struct.pack("<I", slots[2]))[0] >> 1
    if length < 0 or length > MAX_UNITS:
        return dict(ok=False, error="bad length %d" % length, cid=cid, length=length)
    nbytes = length if cid == CID_ONE_BYTE_STRING else length * 2
    nwords = (nbytes + 3) // 4
    missing = [4 + i for i in range(nwords) if (4 + i) not in slots]
    if missing:
        return dict(ok=False, error="missing data slots %s" % missing[:4],
                    cid=cid, length=length)
    raw = b"".join(struct.pack("<I", slots[4 + i]) for i in range(nwords))
    body = raw[:nbytes]
    try:
        value = body.decode("latin-1" if cid == CID_ONE_BYTE_STRING else "utf-16-le")
    except UnicodeDecodeError as e:
        return dict(ok=False, error="decode error: %s" % e, cid=cid, length=length)
    return dict(ok=True, cid=cid, length=length, value=value,
                header=hex(header), raw_bytes=body.hex())


def normalize_truth(truth: Optional[str], cid: int) -> Optional[str]:
    """Dart_StringToCString 给的是 UTF-8 字节串；OneByteString 需折回 Latin-1 再比对。"""
    if truth is None:
        return None
    return truth if cid == CID_TWO_BYTE_STRING else truth.encode("utf-8").decode("latin-1")


def to_stage_arg(text: str) -> str:
    """把任意文本变成可安全经 adb shell 传递的 stage 参数。

    纯 ASCII 且不含 shell/printf 敏感字符时原样传递（日志可读）；否则编码为
    hex:<UTF-8 字节 hex>，由 stage 侧还原，避免 Windows/adb 编码转换损坏文本。
    """
    if all(32 <= ord(c) < 127 for c in text) and not any(c in text for c in '"\\'):
        return text
    return "hex:" + text.encode("utf-8").hex()
