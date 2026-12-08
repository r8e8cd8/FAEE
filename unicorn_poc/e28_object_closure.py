#!/usr/bin/env python3
"""E28 —— PP 一跳对象图的字段引用传递闭包分析(离线)。

E26 dump 了 PP 槽直接引用的 9200 个真实堆对象,但没检查这些对象的
字段又引用了哪些堆对象。本脚本从已 dump 对象出发:
  1) 对每个非字符串对象,按 8B 槽扫描 tagged heap 指针(最低位=1,
     untag 后落在 [heap_base, max_end));排除 code 段指针与 header 槽。
  2) 统计引用指向"已 dump 对象" vs "未 dump 对象"的比例。
  3) BFS 传递闭包:已 dump 对象之间沿字段引用可达的集合。
  4) 输出未 dump 目标清单 —— 设备上线后精确补 dump 的地址。

关键:这是"覆盖率量化 + 补 dump 清单",不是伪造未 dump 对象的内容。
未 dump 对象在沙箱里内存为 0,本脚本如实标出,不填充假数据。

用法:
    py -3.12 unicorn_poc/e28_object_closure.py \
        --snap unicorn_poc/e26_out --out unicorn_poc/e28_out/e28_report.json
"""
from __future__ import annotations
import argparse
import collections
import datetime
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e26_graph_replay import REC_FMT, REC_SIZE, parse_meta_e26, parse_objects
from e25_snapshot import parse_meta


def scan_refs(recs, heap_lo, heap_hi):
    """扫描每个非字符串对象的 tagged heap 引用,返回 {obj_addr: [src,...]}。"""
    refs = collections.defaultdict(list)
    for addr, rec in recs.items():
        if rec["cid"] in (94, 95):   # OneByteString / TwoByteString 数据非指针
            continue
        body = rec["data"]
        nslots = len(body) // 8
        slots = struct.unpack("<%dQ" % nslots, body[:nslots * 8])
        for s in slots:
            if (s & 1) == 1:
                obj = s & ~1
                if heap_lo <= obj < heap_hi:
                    refs[obj].append(addr)
    return refs


def main():
    ap = argparse.ArgumentParser(description="E28 对象字段引用传递闭包分析")
    ap.add_argument("--snap", default="unicorn_poc/e26_out")
    ap.add_argument("--out", default="unicorn_poc/e28_out/e28_report.json")
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)

    meta = parse_meta(os.path.join(args.snap, "e25_meta.txt"))
    gmeta = parse_meta_e26(os.path.join(args.snap, "e26_meta.txt"))
    recs, order, _, _ = parse_objects(os.path.join(args.snap, "e26_objects.bin"))
    heap_lo = gmeta["heap_base"]
    heap_hi = gmeta["max_end"]

    refs = scan_refs(recs, heap_lo, heap_hi)
    total_refs = sum(len(v) for v in refs.values())
    resolved = {o: srcs for o, srcs in refs.items() if o in recs}
    missing = {o: srcs for o, srcs in refs.items() if o not in recs}

    # BFS:从所有已 dump 对象出发,沿字段引用到已 dump 对象的可达闭包
    # (未 dump 对象作为边界节点,不再往下展开)
    reachable = set(recs)
    queue = list(recs)
    while queue:
        cur = queue.pop()
        for tgt in refs.get(cur, []):
            if tgt in recs and tgt not in reachable:
                reachable.add(tgt)
                queue.append(tgt)

    # 每个未 dump 对象被哪些已 dump 对象引用(cid 分布)
    src_cids = collections.Counter()
    for o, srcs in missing.items():
        for s in srcs:
            src_cids[recs[s]["cid"]] += 1

    resolved_refs = sum(len(v) for v in resolved.values())
    missing_refs = sum(len(v) for v in missing.values())
    coverage = resolved_refs / total_refs if total_refs else 1.0
    report = dict(
        experiment="E28: PP 一跳对象图字段引用传递闭包分析",
        time=datetime.datetime.now().isoformat(timespec="seconds"),
        input=dict(snap_dir=args.snap,
                   heap_base=hex(heap_lo), heap_end=hex(heap_hi),
                   objects_dumped=len(recs)),
        summary=dict(
            objects_dumped=len(recs),
            non_string_objects=sum(1 for r in recs.values() if r["cid"] not in (94, 95)),
            field_refs_total=total_refs,
            unique_ref_targets=len(refs),
            resolved_targets=len(resolved),
            missing_targets=len(missing),
            resolved_refs=resolved_refs,
            missing_refs=missing_refs,
            ref_coverage=round(coverage, 4),
            target_coverage=round(len(resolved) / len(refs), 4) if refs else 1.0,
            reachable_closure=len(reachable),
            closure_is_all_dumped=len(reachable) == len(recs),
        ),
        missing_objects=[
            dict(addr=hex(o), ref_count=len(srcs),
                 referenced_by=[dict(addr=hex(s), cid=recs[s]["cid"])
                                for s in srcs[:8]])
            for o, srcs in sorted(missing.items())
        ],
        missing_source_cids=dict(collections.Counter({str(k): v for k, v in src_cids.items()})),
        limits=[
            "只扫描非字符串对象的 8B 对齐槽;tagged 指针按最低位=1 + heap 范围判定,可能有极少数误报",
            "未 dump 对象的内容在沙箱里为 0,本脚本不伪造其字段",
            "header 槽含 class 指针、code 段指针(0x7b4f...)已按 heap 范围排除",
            "设备离线,未做真机 truth 对照;补 dump 清单需设备上线执行",
        ])
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    s = report["summary"]
    print("对象=%d 非字符串=%d 字段引用=%d 引用已解析=%d 引用缺口=%d(%.2f%%) 唯一目标=%d(已解析%d/缺口%d)" % (
        s["objects_dumped"], s["non_string_objects"], s["field_refs_total"],
        s["resolved_refs"], s["missing_refs"], coverage * 100,
        s["unique_ref_targets"], s["resolved_targets"], s["missing_targets"]))
    print("可达闭包=%d/%d, 补 dump 目标=%d 个" % (
        s["reachable_closure"], s["objects_dumped"], s["missing_targets"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
