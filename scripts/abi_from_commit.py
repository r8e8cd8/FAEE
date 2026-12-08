#!/usr/bin/env python3
"""A2 版本串兜底：从 engine commit 精确推导 Dart ABI 契约号。

背景：F-Droid 部分样本（cone/elements/fluffy_board/flutter_http_server/squealer）
的 libflutter.so 被 strip 掉了 Dart 版本字符串，engine_probe 报"版本: 未识别"，
导致按版本查 DART_INITIALIZE_PARAMS_VERSION 表 fail-closed。

精确链（全程官方源，不猜、不按主版本号推断）：
  verified engine commit (40-hex)
    -> flutter/engine@<commit>/DEPS 的 'dart_revision': '<40-hex>'
    -> dart-lang/sdk@<dart_revision>/runtime/include/dart_api.h 的
       DART_INITIALIZE_PARAMS_CURRENT_VERSION (0xN)

每个候选都双通道核对（raw.githubusercontent.com + GitHub Contents API），
两路一致才输出。任一环失败如实返回错误，不回退到启发式。

用法:
  python abi_from_commit.py <engine_rev> [--json]
  python abi_from_commit.py --batch <rev1>,<rev2>,... [--json]
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import urllib.error
import urllib.request

UA = {"User-Agent": "faee-abi-from-commit/1.0"}

DEPS_PATH = "DEPS"
DART_API_PATH = "runtime/include/dart_api.h"
DART_REV_RE = re.compile(r"'dart_revision'\s*:\s*'([0-9a-f]{40})'")
ABI_RE = re.compile(
    r"#define\s+DART_INITIALIZE_PARAMS_CURRENT_VERSION\s+\(?\s*(0x[0-9a-fA-F]+|\d+)"
)

# 双通道：raw 与 GitHub Contents API。两路都读同一文件，结果一致才采纳。
RAW = "https://raw.githubusercontent.com/{repo}/{rev}/{path}"
API = "https://api.github.com/repos/{repo}/contents/{path}?ref={rev}"


def fetch_text(url: str, timeout: float = 20.0) -> str:
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code} {url}") from e


def fetch_raw(repo: str, rev: str, path: str) -> str:
    return fetch_text(RAW.format(repo=repo, rev=rev, path=path))


def fetch_api(repo: str, rev: str, path: str) -> str:
    d = json.loads(fetch_text(API.format(repo=repo, rev=rev, path=path)))
    if d.get("content") is None:
        raise RuntimeError(f"Contents API 无 content: {path}@{rev}")
    return base64.b64decode(d["content"]).decode("utf-8", "replace")


def dual_read(repo: str, rev: str, path: str) -> str:
    """双通道读同一文件，内容一致才返回；否则抛错（fail-closed）。"""
    a = fetch_raw(repo, rev, path)
    b = fetch_api(repo, rev, path)
    # 归一化尾部空白后比对（两通道可能 CRLF/LF 差异）
    if a.strip() != b.strip():
        raise RuntimeError(f"双通道内容不一致: {repo}@{rev}/{path}")
    return a


def resolve(engine_rev: str) -> dict:
    out = {"engine_revision": engine_rev, "ok": False,
           "dart_revision": None, "abi_version": None, "error": None,
           "source": None}
    if not re.fullmatch(r"[0-9a-f]{40}", engine_rev):
        out["error"] = "engine revision 必须是 40 位小写 hex"
        return out
    try:
        # engine 已归档到 flutter-team-archive，两个 repo 都试
        deps = None
        last = None
        for repo in ("flutter/engine", "flutter-team-archive/engine"):
            try:
                deps = dual_read(repo, engine_rev, DEPS_PATH)
                out["source"] = repo
                break
            except Exception as e:
                last = e
        if deps is None:
            raise RuntimeError(f"DEPS 双通道读取失败: {last}")
        m = DART_REV_RE.search(deps)
        if not m:
            raise RuntimeError("DEPS 中未找到 dart_revision")
        dart_rev = m.group(1)
        out["dart_revision"] = dart_rev

        api_h = dual_read("dart-lang/sdk", dart_rev, DART_API_PATH)
        m2 = ABI_RE.search(api_h)
        if not m2:
            raise RuntimeError("dart_api.h 中未找到 ABI 宏")
        val = int(m2.group(1), 16) if m2.group(1).lower().startswith("0x") else int(m2.group(1))
        out["abi_version"] = val
        out["ok"] = True
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="engine commit -> Dart ABI 号（双通道核对）")
    ap.add_argument("rev", nargs="?", help="单个 engine revision (40-hex)")
    ap.add_argument("--batch", help="逗号分隔的多个 engine revision")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    revs = []
    if args.batch:
        revs = [r.strip().lower() for r in args.batch.split(",") if r.strip()]
    elif args.rev:
        revs = [args.rev.strip().lower()]
    else:
        ap.error("需要 <rev> 或 --batch")

    results = []
    for i, r in enumerate(revs, 1):
        res = resolve(r)
        results.append(res)
        if not args.json:
            status = "OK" if res["ok"] else "FAIL"
            print(f"[{i}/{len(revs)}] {r[:12]} {status} "
                  f"dart_rev={(res['dart_revision'] or '-')[:12]} "
                  f"ABI={res['abi_version']} err={res['error']}", flush=True)
    if args.json:
        print(json.dumps(results if len(results) > 1 else results[0],
                         ensure_ascii=False, indent=2))
    ok = sum(1 for r in results if r["ok"])
    if not args.json:
        print(f"汇总: {ok}/{len(results)} 精确解析成功")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
