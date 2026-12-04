#!/usr/bin/env python3
"""U9 第二个 Flutter App (LocalSend) 端到端 truth 复现脚本。

流程：真机 e9invoke/FAEE_DUMP 取真值 → 真机 e25snap 抓 AOT 闭包入口现场
→ 拉取快照 → e34_trap_restore 离线回放 → 逐字节对照返回对象。

假设 /data/local/tmp/faee 下已部署 LocalSend 1.19.0 的 libapp.so/libflutter.so
和用 -DFAEE_PROFILE_LOCAL 编译的 faee_probe。
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POC = os.path.join(ROOT, "unicorn_poc")
DEVICE_DIR = "/data/local/tmp/faee"


def run(cmd, **kw):
    print("+", " ".join(cmd))
    return subprocess.run(cmd, check=True, text=True,
                          capture_output=True, encoding="utf-8",
                          errors="replace", **kw)


def device_truth(func):
    out = run(["adb", "shell",
               "FAEE_IRREGEXP=1 FAEE_DUMP=1 %s/faee_host %s e9invoke %s" %
               (DEVICE_DIR, DEVICE_DIR, func)]).stdout
    words = re.findall(r"\[E12\]\s+\+0x([0-9a-fA-F]{2})\s+=\s+0x([0-9a-fA-F]{8})", out)
    # 只取对象自身 0x20 字节：0x20 之后是相邻对象，逐次运行本就不同。
    words = [(o, w) for o, w in words if int(o, 16) < 0x20]
    if not words:
        raise SystemExit("真机 FAEE_DUMP 未产生 [E12] 字段，原始输出：\n" + out[-2000:])
    raw = " ".join("%02x%02x%02x%02x" % (
        int(w, 16) & 0xFF, (int(w, 16) >> 8) & 0xFF,
        (int(w, 16) >> 16) & 0xFF, (int(w, 16) >> 24) & 0xFF)
        for _, w in words)
    m = re.search(r"\[E12\] result tagged=0x[0-9a-fA-F]+ untagged=0x[0-9a-fA-F]+ cid=(\d+)", out)
    if not m:
        raise SystemExit("真机 FAEE_DUMP 未产生 cid")
    tostring = re.search(r'result\.ToString\(\) = "([^"]*)"', out)
    return dict(function=func, cid=int(m.group(1)), raw_obj_hex=raw,
                tostring=tostring.group(1) if tostring else None,
                source="真机 FAEE_DUMP (LocalSend 1.19.0)")


def device_snap(func, snapdir):
    run(["adb", "shell",
         "rm -rf %s/u9_e2e && mkdir -p %s/u9_e2e && "
         "cp %s/libapp.so %s/libflutter.so %s/u9_e2e/ && "
         "FAEE_IRREGEXP=1 %s/faee_probe %s/u9_e2e e25snap %s '' z:" %
         (DEVICE_DIR, DEVICE_DIR, DEVICE_DIR, DEVICE_DIR, DEVICE_DIR,
          DEVICE_DIR, DEVICE_DIR, func)])
    shutil.rmtree(snapdir, ignore_errors=True)
    os.makedirs(snapdir, exist_ok=True)
    with open(os.path.join(POC, "u9_out", "u9_e2e_snap.tar"), "wb") as f:
        subprocess.run(["adb", "exec-out",
                        "cd %s/u9_e2e && tar cf - e25_*" % DEVICE_DIR],
                       stdout=f, check=True)
    run(["tar", "xf", os.path.join(POC, "u9_out", "u9_e2e_snap.tar"),
         "-C", snapdir])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--func", default="_emptyPatterns")
    ap.add_argument("--snap", default=os.path.join(POC, "u9_out", "e2e_snap"))
    ap.add_argument("--out", default=os.path.join(POC, "u9_out", "u9_e2e_report.json"))
    ap.add_argument("--skip-snap", action="store_true")
    args = ap.parse_args()

    os.makedirs(args.snap, exist_ok=True)
    truth = device_truth(args.func)
    if not args.skip_snap:
        device_snap(args.func, args.snap)
    truth_path = os.path.join(args.snap, "truth.json")
    with open(truth_path, "w", encoding="utf-8") as f:
        json.dump(truth, f, ensure_ascii=False, indent=2)

    run([sys.executable, os.path.join(POC, "e34_trap_restore.py"),
         os.path.join(ROOT, "analysis/autobuild_localsend/binaries/lib/arm64-v8a/libapp.so"),
         "--libflutter",
         os.path.join(ROOT, "analysis/autobuild_localsend/binaries/lib/arm64-v8a/libflutter.so"),
         "--snap", args.snap, "--out", args.out,
         "--heap-dump", "--iso-dump", "--no-lse",
         "--stop-at-return", "--decode-result", "--truth", truth_path,
         "--max-insns", "500000"])
    report = json.load(open(args.out, encoding="utf-8"))
    result = report.get("result") or {}
    print("U9_E2E func=%s insns=%d cid=%s checks=%s pass=%s" % (
        args.func, report["execution"]["insns"], result.get("cid"),
        result.get("truth_checks"), result.get("truth_pass")))
    return 0 if result.get("truth_pass") else 1


if __name__ == "__main__":
    sys.exit(main())
