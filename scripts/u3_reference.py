"""U3 步骤 9 参照数据生成：用现有 FAEE（E26）的对象解析逻辑解码真机 dump，
输出 TSV 供 Java DartObjectDecoder 逐条对照（Unidbg 侧结果必须与真机 dump 解析结果一致）。

格式（制表符分隔）:
  S<TAB>addr<TAB>cid<TAB>length<TAB>utf8-hex     字符串
  A<TAB>addr<TAB>cid<TAB>length                  数组（length 取 +12 的 Smi32）
  C<TAB>addr<TAB>cid<TAB>size                    闭包
  I<TAB>addr<TAB>cid<TAB>size                    其他实例

用法:
    py -3.12 scripts/u3_reference.py unicorn_poc/e26_out unicorn_poc/u3_out/u3_reference.tsv
"""
from __future__ import annotations
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "unicorn_poc"))
from e26_graph_replay import parse_objects, decode_string  # noqa: E402

STRINGS = (94, 95)
ARRAYS = (90, 91, 92)
CLOSURE = 57


def main():
    snap, out = sys.argv[1], sys.argv[2]
    records, order, _, _ = parse_objects(os.path.join(snap, "e26_objects.bin"))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    n = {"S": 0, "A": 0, "C": 0, "I": 0}
    bad_arrays = 0
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for r in order:
            cid = r["cid"]
            raw = r["data"]
            if cid in STRINGS:
                text = decode_string(r)
                if text is None:
                    continue
                f.write("S\t0x%x\t%d\t%d\t%s\n" % (
                    r["addr"], cid, len(text), text.encode("utf-8").hex()))
                n["S"] += 1
            elif cid in ARRAYS:
                length = struct.unpack_from("<i", raw, 12)[0] >> 1
                if length > (r["size"] - 16) // 4:
                    bad_arrays += 1
                f.write("A\t0x%x\t%d\t%d\n" % (r["addr"], cid, length))
                n["A"] += 1
            elif cid == CLOSURE:
                f.write("C\t0x%x\t%d\t%d\n" % (r["addr"], cid, r["size"]))
                n["C"] += 1
            elif cid < 45 or cid >= 171:
                pass   # VM 内部对象 / Null：不属于业务 Instance
            else:
                f.write("I\t0x%x\t%d\t%d\n" % (r["addr"], cid, r["size"]))
                n["I"] += 1
    print("reference:", n, "arrays_length_over_capacity:", bad_arrays, "->", out)


if __name__ == "__main__":
    main()
