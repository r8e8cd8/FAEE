#!/usr/bin/env python3
"""U9 第二个 Flutter App (LocalSend) AOT 叶子闭包端到端 truth 复现/矩阵脚本。

单目标流程：真机 e9invoke/FAEE_DUMP 取真值 → 真机 e25snap 抓 AOT 闭包入口现场
→ 拉取快照 → e34_trap_restore 离线回放 → 逐字节对照返回对象。

--matrix 跑 4 个已验收零参数目标；--arg-matrix 跑探索性单参数目标（不作为发布验收）；
--aggregate-only 不碰设备，只汇总已有报告（适合离线复核/CI）。

假设 /data/local/tmp/faee 下已部署 LocalSend 1.19.0 的 libapp.so/libflutter.so
和用 -DFAEE_PROFILE_LOCAL 编译的 faee_probe。
"""
from __future__ import annotations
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

# (真机闭包名, 快照目录名, 回放报告名, 实参 spec；z: 表示零参数)
# 正式验收矩阵：4 个 AOT 静态零参数叶子，全部逐字段一致（发布口径）。
MATRIX = [
    ("_emptyPatterns", "e2e_snap", "u9_e2e_report.json", "z:"),
    ("_emptySymbols@939519251", "e2e_snap_m0", "u9_e2e_report_m0.json", "z:"),
    ("_sl_rule@1044013397", "e2e_snap_m1", "u9_e2e_report_m1.json", "z:"),
    ("_newEmpty@3099033", "e2e_snap_m2", "u9_e2e_report_m2.json", "z:"),
]
# 探索矩阵：自定义实参。真机 truth 均可取得，但离线回放可能落入 E38 的
# 运行期生成代码边界（已实测 canonicalizedLocale 分叉），不作为发布验收。
ARG_MATRIX = [
    ("canonicalizedLocale", "e2e_snap_a0", "u9_arg_report_a0.json", "s:en_US"),
    ("shortLocale", "e2e_snap_a1", "u9_arg_report_a1.json", "s:en_US"),
    ("localeExists", "e2e_snap_a2", "u9_arg_report_a2.json", "s:en_US"),
    ("buildRegExpFromIpFilter", "e2e_snap_a3", "u9_arg_report_a3.json", "s:192.168.1.1"),
]
MATRIX_REPORT = os.path.join(POC, "u9_out", "u9_truth_matrix_report.json")
ARG_MATRIX_REPORT = os.path.join(POC, "u9_out", "u9_arg_matrix_report.json")


def run(cmd, **kw):
    print("+", " ".join(cmd))
    return subprocess.run(cmd, check=True, text=True,
                          capture_output=True, encoding="utf-8",
                          errors="replace", **kw)


def device_truth(func, arg_spec="z:"):
    suffix = "" if arg_spec == "z:" else " " + arg_spec
    out = run(["adb", "shell",
               "FAEE_IRREGEXP=1 FAEE_DUMP=1 %s/faee_host %s e9invoke '%s'%s" %
               (DEVICE_DIR, DEVICE_DIR, func, suffix)]).stdout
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
    return dict(function=func, arg=arg_spec, cid=int(m.group(1)), raw_obj_hex=raw,
                tostring=tostring.group(1) if tostring else None,
                source="真机 FAEE_DUMP (LocalSend 1.19.0)")


def device_snap(func, snapdir, arg_spec="z:"):
    # 闭包名含 '@' 安全；若将来目标名含 '$' 需在这里加引号。
    run(["adb", "shell",
         "rm -rf %s/u9_e2e && mkdir -p %s/u9_e2e && "
         "cp %s/libapp.so %s/libflutter.so %s/u9_e2e/ && "
         "FAEE_IRREGEXP=1 %s/faee_probe %s/u9_e2e e25snap %s '' %s" %
         (DEVICE_DIR, DEVICE_DIR, DEVICE_DIR, DEVICE_DIR, DEVICE_DIR,
          DEVICE_DIR, DEVICE_DIR, func, arg_spec)])
    shutil.rmtree(snapdir, ignore_errors=True)
    os.makedirs(snapdir, exist_ok=True)
    with open(os.path.join(POC, "u9_out", "u9_e2e_snap.tar"), "wb") as f:
        subprocess.run(["adb", "exec-out",
                        "cd %s/u9_e2e && tar cf - e25_*" % DEVICE_DIR],
                       stdout=f, check=True)
    run(["tar", "xf", os.path.join(POC, "u9_out", "u9_e2e_snap.tar"),
         "-C", snapdir])


def replay(snapdir, out):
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
    return dict(function=func, arg=truth.get("arg"), insns=report["execution"]["insns"],
                truth_cid=truth["cid"], tostring=truth.get("tostring"),
                replay_cid=result.get("cid"), checks=result.get("truth_checks"),
                truth_pass=bool(result.get("truth_pass")))


def run_one(func, snapdir, out, arg_spec="z:", skip_snap=False):
    os.makedirs(snapdir, exist_ok=True)
    truth = device_truth(func, arg_spec)
    if not skip_snap:
        device_snap(func, snapdir, arg_spec)
    with open(os.path.join(snapdir, "truth.json"), "w", encoding="utf-8") as f:
        json.dump(truth, f, ensure_ascii=False, indent=2)
    replay(snapdir, out)
    return summarize(func, snapdir, out)


def write_matrix(rows, out_path, exploratory=False):
    doc = {
        "experiment": "U9: LocalSend AOT 静态叶子闭包端到端 truth 矩阵",
        "app": "LocalSend 1.19.0 (libapp.so 推入 /data/local/tmp/faee)",
        "method": "真机 FAEE_DUMP truth → e25snap 现场(含自定义实参) → e34 离线回放 → 对象头 cid + 0x20 字节逐字段对照",
        "truth_passed": sum(1 for r in rows if r["truth_pass"]),
        "total": len(rows),
        "rows": rows,
        "status": "exploratory/not-release-acceptance" if exploratory else "release-acceptance",
        "boundary": "仅 AOT 静态代码叶子闭包；含 JIT 的长函数按 E38 边界迭代调试",
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--func", default="_emptyPatterns")
    ap.add_argument("--arg", default="z:", help="实参 spec: z:/s:.../i:.../b:...")
    ap.add_argument("--snap", default=os.path.join(POC, "u9_out", "e2e_snap"))
    ap.add_argument("--out", default=os.path.join(POC, "u9_out", "u9_e2e_report.json"))
    ap.add_argument("--skip-snap", action="store_true")
    ap.add_argument("--matrix", action="store_true", help="跑/汇总 4 个已验收零参数目标")
    ap.add_argument("--arg-matrix", action="store_true",
                    help="探索性单参数矩阵，不作为发布验收")
    ap.add_argument("--aggregate-only", action="store_true", help="不碰设备，只汇总已有报告")
    args = ap.parse_args()

    if args.matrix or args.arg_matrix:
        targets = ARG_MATRIX if args.arg_matrix else MATRIX
        report_path = ARG_MATRIX_REPORT if args.arg_matrix else MATRIX_REPORT
        rows = []
        for func, snapname, repname, arg_spec in targets:
            snapdir = os.path.join(POC, "u9_out", snapname)
            out = os.path.join(POC, "u9_out", repname)
            row = (summarize(func, snapdir, out) if args.aggregate_only
                   else run_one(func, snapdir, out, arg_spec))
            rows.append(row)
            print("U9_%sMATRIX func=%-28s arg=%-16s insns=%4d cid=%-5s checks=%s pass=%s" %
                  ("ARG_" if args.arg_matrix else "", func, row["arg"] or "z:",
                   row["insns"], row["replay_cid"], row["checks"], row["truth_pass"]))
        doc = write_matrix(rows, report_path, exploratory=args.arg_matrix)
        print("U9_%sMATRIX_SUMMARY %d/%d report=%s" %
              ("ARG_" if args.arg_matrix else "", doc["truth_passed"],
               doc["total"], report_path))
        return 0 if doc["truth_passed"] == doc["total"] else 1

    row = run_one(args.func, args.snap, args.out, args.arg, args.skip_snap)
    print("U9_E2E func=%s arg=%s insns=%d cid=%s checks=%s pass=%s" %
          (row["function"], row["arg"], row["insns"], row["replay_cid"],
           row["checks"], row["truth_pass"]))
    return 0 if row["truth_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
