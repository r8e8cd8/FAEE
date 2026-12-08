#!/usr/bin/env python3
"""从任意 libapp.so 提取 Dart snapshot 版本哈希并查 Thread 偏移表。

通用性设计：哈希按官方 make_version.py 语义（15 个 runtime/vm 源文件 MD5），
SDK 开源、任意 released 版本均可复算/建表。偏移按 SDK 版本唯一确定，
与 App 无关 —— 新 App 只需查表，不需要逐 App 逆向。

用法：
    python scripts/dart_snapshot_version.py <libapp.so路径> [--table profiles/dart_thread_offsets.json]
"""
from __future__ import annotations
import argparse
import json
import re
import sys


def snapshot_version_hash(path: str, max_scan: int = 1 << 22) -> str:
    """libapp.so 的 VM snapshot data 段开头含 32 字符版本哈希。

    段 vaddr 一般 == 文件偏移（Dart AOT 的 LOAD 段 offset==vaddr），
    保险起见直接在文件头 4MB 内搜索哈希串（快照头特征：哈希后跟
    'product no-code_comments' 等特性串）。
    """
    data = open(path, 'rb').read(max_scan)
    m = re.search(rb'[0-9a-f]{32}product no-code_comments', data)
    if not m:
        # 退一步：只找哈希形态
        m = re.search(rb'[0-9a-f]{32}', data[0x340:0x340 + 256])
        if not m:
            raise SystemExit(f'{path}: 未找到 snapshot 版本哈希')
        return m.group(0).decode()
    return m.group(0)[:32].decode()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('libapp')
    ap.add_argument('--table', default=None,
                    help='dart_thread_offsets.json 路径（默认：本仓库 profiles/ 下自动找）')
    a = ap.parse_args()

    h = snapshot_version_hash(a.libapp)
    print(f'snapshot_hash = {h}')

    table = a.table
    if table is None:
        import os
        cand = os.path.join(os.path.dirname(__file__), '..',
                            'flutter-aot-inspector', 'profiles', 'dart_thread_offsets.json')
        table = cand if os.path.exists(cand) else None
    if table:
        d = json.load(open(table, encoding='utf-8'))
        v = d['versions'].get(h)
        if v:
            print(f'SDK          = {v["sdk"]}')
            print('thread offsets:', json.dumps(v['thread'], indent=2))
        else:
            print(f'表中无 {h}：用 host/ref/make_version_*.py 对应 SDK 源码复算建表'
                  f'，或用调用桩反汇编+消融实测补一行')
    else:
        print('（未找到偏移表，仅输出哈希）')


if __name__ == '__main__':
    sys.exit(main())
