#!/usr/bin/env python3
"""全量枚举 Dart SDK 发布版本的 Dart_InitializeParams ABI 契约号。

范围（"所有版本"的准确定义）：
  - dart-lang/sdk 全部 **stable** tag（X.Y.Z，232 个）；dev/beta 内部构建快照
    （7805 个）不是发布版本，不作为独立版本登记，但会记录数量与排除理由。
  - Flutter 官方 releases JSON 所有 dart_sdk_version（含 beta build tag）。
  - 历史已核对样本版本。
  取三者并集。

每个版本双通道读取 runtime/include/dart_api.h：
  - raw.githubusercontent.com 原始文件
  - GitHub Contents API (base64 content)
只有两路成功、提取的 DART_INITIALIZE_PARAMS_CURRENT_VERSION 一致才登记为 verified；
两路都成功但都没有该宏 => legacy_not_applicable（Dart 2.10 及更早尚无此 ABI 字段，
不是网络错误也不是猜值失败）；其余一律 failed 如实记录。

并发 8 路；实时打印进度。绝不猜值、不套用邻近版本。
"""
from __future__ import annotations
import argparse
import base64
import concurrent.futures
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKDIR = r"C:\Users\yfh\WorkBuddy\2026-12-02-12-14-23"
TAGS_CACHE = os.path.join(ROOT, "analysis", "dart_sdk_all_tags.json")
OUT_JSON = os.path.join(ROOT, "analysis", "abi_all_versions.json")
FLUTTER_RELEASES = os.path.join(WORKDIR, "通用性测试日志", "flutter_releases.json")
OLD_VERIFIED = os.path.join(ROOT, "analysis", "abi_versions_verified.json")
LOG = os.path.join(WORKDIR, "通用性测试日志", "abi_all_versions.log")

PROXY = "http://127.0.0.1:7897"
for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
    os.environ[k] = PROXY

# 官方头文件里的宏带括号：#define DART_INITIALIZE_PARAMS_CURRENT_VERSION (0x0000000B)
MACRO_RE = re.compile(
    r"#define\s+DART_INITIALIZE_PARAMS_CURRENT_VERSION\s+\(?\s*"
    r"(0x[0-9a-fA-F]+|\d+)\s*\)?")
STABLE_RE = re.compile(r"^\d+\.\d+\.\d+$")
PRERELEASE_RE = re.compile(r"^\d+\.\d+\.\d+-\d+\.\d+\.(beta|dev|alpha)$")

_log_fh = None
_print_lock = __import__("threading").Lock()


def log(msg):
    with _print_lock:
        line = time.strftime("[%H:%M:%S] ") + str(msg)
        print(line, flush=True)
        if _log_fh:
            _log_fh.write(line + "\n")
            _log_fh.flush()


def get_token():
    try:
        return subprocess.check_output(["gh", "auth", "token"],
                                       stderr=subprocess.DEVNULL,
                                       text=True).strip()
    except Exception:
        return ""


def fetch(url, token="", timeout=30, retries=2):
    hdr = {"User-Agent": "faee-abi-enumerator", "Accept": "*/*"}
    if token and "api.github.com" in url:
        hdr["Authorization"] = "Bearer " + token
    last = None
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers=hdr)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (403, 429):
                time.sleep(2 ** i)
                continue
            raise
        except Exception as e:
            last = e
            time.sleep(1)
    raise last


def fetch_all_tags(token):
    tags, page = [], 1
    while True:
        st, body = fetch("https://api.github.com/repos/dart-lang/sdk/tags"
                         "?per_page=100&page=%d" % page, token)
        chunk = json.loads(body.decode("utf-8"))
        tags.extend(t["name"] for t in chunk)
        if page % 10 == 0 or not chunk:
            log("tags page %d: total %d" % (page, len(tags)))
        if 'rel="next"' not in "" or not chunk:
            # Link header 不再读取（简化）：chunk < 100 即末页
            break
        if len(chunk) < 100:
            break
        page += 1
        if page > 200:
            log("WARN: tag 分页超过 200 页提前停止")
            break
    return tags


def normalize_flutter_versions():
    out = set()
    if not os.path.exists(FLUTTER_RELEASES):
        log("WARN: flutter_releases.json 不存在")
        return out
    d = json.load(open(FLUTTER_RELEASES, encoding="utf-8"))
    for r in d.get("releases", []):
        v = (r.get("dart_sdk_version") or "").strip()
        if not v:
            continue
        m = re.match(r"^(\d+\.\d+\.\d+)\s+\(build\s+([^)]+)\)", v)
        if m:
            out.add(m.group(2).strip())
        elif STABLE_RE.match(v):
            out.add(v)
    return out


def extract_macro(text):
    m = MACRO_RE.search(text)
    if not m:
        return None
    raw = m.group(1)
    return int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10)


def verify_one(tag, token):
    res, err = {}, {}
    for name, url in (
        ("raw", "https://raw.githubusercontent.com/dart-lang/sdk/%s/"
               "runtime/include/dart_api.h" % tag),
        ("api", "https://api.github.com/repos/dart-lang/sdk/contents/"
                "runtime/include/dart_api.h?ref=%s" % tag),
    ):
        try:
            st, body = fetch(url, token)
            if name == "api":
                data = json.loads(body.decode("utf-8"))
                text = base64.b64decode(data.get("content", "")).decode(
                    "utf-8", "replace")
            else:
                text = body.decode("utf-8", "replace")
            res[name] = extract_macro(text)
            if res[name] is None:
                err[name] = "宏不存在 (HTTP %d)" % st
        except Exception as e:
            res[name] = None
            err[name] = "%s: %s" % (type(e).__name__, str(e)[:120])
    if res["raw"] is not None and res["raw"] == res["api"]:
        status = "OK"
    elif res["raw"] is None and res["api"] is None and not any(
            "HTTP" in (err[k] or "") for k in ("raw", "api")):
        status = "FETCH_ERROR"
    elif all("宏不存在" in (err[k] or "") for k in ("raw", "api")):
        status = "LEGACY_NO_MACRO"
    else:
        status = "MISMATCH_OR_ERROR"
    return {
        "tag": tag, "raw": res["raw"], "api": res["api"],
        "value": res["raw"] if status == "OK" else None,
        "status": status, "errors": err,
    }


def main():
    global _log_fh
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    _log_fh = open(LOG, "a", encoding="utf-8")
    log("=" * 74)
    log("全量 ABI 契约号核对（stable 发布版 + Flutter 引用版本，双通道并发）")
    token = get_token()
    log("GitHub token: %s" % ("已获取" if token else "未获取"))

    if a.offline and os.path.exists(TAGS_CACHE):
        tags = json.load(open(TAGS_CACHE, encoding="utf-8"))
        log("从缓存读取 tag %d 个" % len(tags))
    else:
        tags = fetch_all_tags(token)
        json.dump(tags, open(TAGS_CACHE, "w", encoding="utf-8"),
                  ensure_ascii=False, indent=1)
        log("tag 拉取完成 %d 个" % len(tags))

    stable = {t for t in tags if STABLE_RE.match(t)}
    pre_count = sum(1 for t in tags if PRERELEASE_RE.match(t))
    flutter = normalize_flutter_versions()
    old = set()
    if os.path.exists(OLD_VERIFIED):
        old = set(json.load(open(OLD_VERIFIED, encoding="utf-8")).get("raw", {}))

    versions = sorted(stable | flutter | old,
                      key=lambda s: [int(x) for x in re.findall(r"\d+", s)[:4]])
    log("SDK stable=%d, Flutter 引用=%d, 历史=%d => 并集 %d" %
        (len(stable), len(flutter), len(old), len(versions)))
    log("排除 dev/beta 内部构建快照 %d 个（非发布版本，不作为独立版本登记）" % pre_count)
    log("开始并发核对 workers=%d ..." % a.workers)

    results, legacy, failed = {}, {}, {}
    done = 0
    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = {ex.submit(verify_one, v, token): v for v in versions}
        for fut in concurrent.futures.as_completed(futs):
            v = futs[fut]
            try:
                r = fut.result()
            except Exception as e:
                r = {"tag": v, "raw": None, "api": None, "value": None,
                     "status": "EXCEPTION", "errors": {"exception": str(e)[:160]}}
            done += 1
            if r["status"] == "OK":
                results[v] = r["value"]
            elif r["status"] == "LEGACY_NO_MACRO":
                legacy[v] = r
            else:
                failed[v] = r
            if done % 10 == 0 or done == len(versions):
                log("进度 %d/%d  OK=%d LEGACY=%d FAIL=%d  (%.0fs)" %
                    (done, len(versions), len(results), len(legacy),
                     len(failed), time.time() - t0))

    out = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "method": "raw.githubusercontent.com + GitHub Contents API 双通道；"
                  "DART_INITIALIZE_PARAMS_CURRENT_VERSION 两路一致才登记",
        "scope": {
            "sdk_stable_tags": len(stable),
            "flutter_dart_versions": len(flutter),
            "historical_verified": len(old),
            "union_count": len(versions),
            "excluded_prerelease_build_snapshots": pre_count,
            "excluded_reason": "dev/beta 构建快照非发布版本，不独立登记",
        },
        "verified_count": len(results),
        "legacy_no_macro_count": len(legacy),
        "failed_count": len(failed),
        "elapsed_seconds": round(time.time() - t0, 1),
        "verified": dict(sorted(results.items())),
        "legacy_no_macro": dict(sorted(legacy.items())),
        "failed": dict(sorted(failed.items())),
    }
    json.dump(out, open(OUT_JSON, "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    log("完成：OK=%d LEGACY=%d FAIL=%d，耗时 %.1fs" %
        (len(results), len(legacy), len(failed), time.time() - t0))
    log("结果文件: %s" % OUT_JSON)
    log("=" * 74)
    _log_fh.close()


if __name__ == "__main__":
    main()
