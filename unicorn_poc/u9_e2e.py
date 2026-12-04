#!/usr/bin/env python3
"""U9 第二个 Flutter App (LocalSend) AOT 叶子闭包端到端 truth 复现/矩阵脚本。

单目标流程：真机 e9invoke/FAEE_DUMP 取真值 → 真机 e25snap 抓 AOT 闭包入口现场
→ 拉取快照 → e34_trap_restore 离线回放 → 逐字节对照返回对象。

--matrix 一次跑四个已验证的零参数 AOT 闭包；--aggregate-only 不碰设备，
只汇总已有报告（适合离线复核/CI）。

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

# (真机闭包名, 快照目录名, 回放报告名)
MATRIX = [
    ("_emptyPatterns", "e2e_snap", "u9_e2e_report.json"),
    ("_emptySymbols@939519251", "e2e_snap_m0", "u9_e2e_report_m0.json"),
    ("_sl_rule@1044013397", "e2e_snap_m1", "u9_e2e_report_m1.json"),
    ("_newEmpty@3099033", "e2e_snap_m2", "u9_e2e_report_m2.json"),
]
MATRIX_REPORT = os.path.join(POC, "u9_out", "u9_truth_matrix_report.json")


def run(cmd, **kw):
    print("+", " ".join(cmd))
    return subprocess.run(cmd, check=True, text=True,
                          capture_output=True, encoding="utf-8",
                          errors="replace", **kw)


def device_truth(func):
    out = run(["adb", "shell",
               "FAEE_IRREGEXP=1 FAEE_DUMP=1 %s/faee_host %s e9invoke '%s'" %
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
    # 闭包名含 '@' 安全；若将来目标名含 '$' 需在这里加引号。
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


def replay(func, snapdir, out):
    run([sys.executable, os.path.join(POC, "e34_trap_restore.py"),
         os.path.join(ROOT, "analysis/autobuild_localsend/binaries/lib/arm64-v8a/libapp.so"),
         "--libflutter",
         os.path.join(ROOT, "analysis/autobuild_localsend/binaries/lib/arm64-v8a/libflutter.so"),
         "--snap", snapdir, "--out", out,
         "--heap-dump", "--iso-dump", "--no-lse",
         "--stop-at-return", "--decode-result", "--truth",
         os.path.join(snapdir, "truth.json"), "--max-insns", "500000"])


def summarize(func, snapdir, out):
    truth = json.load(open(os.path.join(snapdir, "truth.json"), encoding="utf-8"))
    report = json.load(open(out, encoding="utf-8"))
    result = report.get("result") or {}
    return dict(function=func, insns=report["execution"]["insns"],
                truth_cid=truth["cid"], tostring=truth.get("tostring"),
                replay_cid=result.get("cid"),
                checks=result.get("truth_checks"),
                truth_pass=bool(result.get("truth_pass")))


def run_one(func, snapdir, out, skip_snap=False):
    os.makedirs(snapdir, exist_ok=True)
    truth = device_truth(func)
    if not skip_snap:
        device_snap(func, snapdir)
    with open(os.path.join(snapdir, "truth.json"), "w", encoding="utf-8") as f:
        json.dump(truth, f, ensure_ascii=False, indent=2)
    replay(func, snapdir, out)
    return summarize(func, snapdir, out)


def write_matrix(rows):
    doc = {
        "experiment": "U9: LocalSend AOT 静态叶子闭包端到端 truth 矩阵",
        "app": "LocalSend 1.19.0 (libapp.so 推入 /data/local/tmp/faee)",
        "method": "真机 FAEE_DUMP truth → e25snap 现场 → e34 离线回放 → 对象头 cid + 0x20 字节逐字段对照",
        "truth_passed": sum(1 for r in rows if r["truth_pass"]),
        "total": len(rows),
        "rows": rows,
        "boundary": "仅 AOT 静态代码零参数叶子闭包；含 JIT 的长函数按 E38 边界迭代调试",
    }
    with open(MATRIX_REPORT, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--func", default="_emptyPatterns")
    ap.add_argument("--snap", default=os.path.join(POC, "u9_out", "e2e_snap"))
    ap.add_argument("--out", default=os.path.join(POC, "u9_out", "u9_e2e_report.json"))
    ap.add_argument("--skip-snap", action="store_true")
    ap.add_argument("--matrix", action="store_true", help="跑/汇总四个已验证目标")
    ap.add_argument("--aggregate-only", action="store_true", help="不碰设备，只汇总已有报告")
    args = ap.parse_args()

    if args.matrix:
        rows = []
        for func, snapname, repname in MATRIX:
            snapdir = os.path.join(POC, "u9_out", snapname)
            out = os.path.join(POC, "u9_out", repname)
            row = (summarize(func, snapdir, out) if args.aggregate_only
                   else run_one(func, snapdir, out))
            rows.append(row)
            print("U9_MATRIX func=%-28s insns=%4d cid=%-5s checks=%s pass=%s" %
                  (func, row["insns"], row["replay_cid"],
                   row["checks"], row["truth_pass"]))
        doc = write_matrix(rows)
        print("U9_MATRIX_SUMMARY %d/%d report=%s" %
              (doc["truth_passed"], doc["total"], MATRIX_REPORT))
        return 0 if doc["truth_passed"] == doc["total"] else 1

    row = run_one(args.func, args.snap, args.out, args.skip_snap)
    print("U9_E2E func=%s insns=%d cid=%s checks=%s pass=%s" %
          (row["function"], row["insns"], row["replay_cid"],
           row["checks"], row["truth_pass"]))
    return 0 if row["truth_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
