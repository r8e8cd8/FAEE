#!/usr/bin/env python3
"""通过 GitHub Git Data API 推送，绕过被代理封锁的 github.com git 传输域名。

仅用 api.github.com（代理可达）+ gh auth token。基于远端 base commit 创建
blob -> tree -> commit -> 更新 ref，一次性提交全部差异文件。
"""
import base64
import json
import os
import subprocess
import sys
import urllib.request

REPO = "r8e8cd8/FAEE"
BASE_SHA = "310dfb93d7ad9812048c502588e3e2a569a216a8"
LOCAL_ROOT = r"C:\Users\yfh\Desktop\FAEE_P0"
COMMIT_MSG = ("feat(compat): add generic cross-version gate, invoke tests and profiles\n\n"
              "Pushed via GitHub API (github.com git transport blocked by proxy).")

# (status, path): A/M = 本地内容, D = 删除
CHANGES = [
    ("M", "docs/COLDSTART_VERIFICATION.md"),
    ("A", "faee-unidbg/src/test/java/com/faee/unidbg/test/U11GenericGateTest.java"),
    ("A", "faee-unidbg/src/test/java/com/faee/unidbg/test/U11GenericInvokeTest.java"),
    ("A", "faee-unidbg/src/test/java/com/faee/unidbg/test/U11GenericProbeTest.java"),
    ("A", "faee-unidbg/tools/analyze_idlefish_bss.py"),
    ("A", "flutter-aot-inspector/profiles/aves129-arm64.json"),
    ("A", "flutter-aot-inspector/profiles/aves129-arm64.vm.json"),
    ("A", "flutter-aot-inspector/profiles/avesgallery-arm64.json"),
    ("A", "flutter-aot-inspector/profiles/avesgallery-arm64.vm.json"),
    ("A", "flutter-aot-inspector/profiles/awfar-arm64.json"),
    ("A", "flutter-aot-inspector/profiles/awfar-arm64.vm.json"),
    ("A", "flutter-aot-inspector/profiles/billddesk-arm64.json"),
    ("A", "flutter-aot-inspector/profiles/hackernews-arm64.json"),
    ("A", "flutter-aot-inspector/profiles/hackernews-arm64.vm.json"),
    ("A", "flutter-aot-inspector/profiles/imagesorter-arm64.json"),
    ("A", "flutter-aot-inspector/profiles/imagesorter-arm64.vm.json"),
    ("A", "flutter-aot-inspector/profiles/mybmw-arm64.json"),
    ("A", "flutter-aot-inspector/profiles/mybmw-arm64.vm.json"),
    ("A", "flutter-aot-inspector/profiles/tiniesmerge-arm64.json"),
    ("M", "unicorn_poc/native_probe/gen_probe_config.py"),
]

TOKEN = subprocess.check_output(["gh", "auth", "token"], text=True).strip()
API = f"https://api.github.com/repos/{REPO}"
HEADERS = {
    "Authorization": f"Bearer {TOKEN}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "Content-Type": "application/json",
    "User-Agent": "faee-api-push",
}


def api(method, path, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(API + path, data=data, headers=HEADERS, method=method)
    with urllib.request.urlopen(req, timeout=90) as r:
        return json.load(r)


def main():
    # 1. base tree
    base = api("GET", f"/git/commits/{BASE_SHA}")
    base_tree = base["tree"]["sha"]
    print(f"[1/5] base tree = {base_tree}")

    # 2. blobs
    tree_entries = []
    for status, path in CHANGES:
        local = os.path.join(LOCAL_ROOT, path.replace("/", os.sep))
        if status == "D":
            tree_entries.append({"path": path, "mode": "100644", "type": "blob", "sha": None})
            continue
        # 用 git 索引中的规范内容（LF），而不是工作区文件（autocrlf=true 下是 CRLF），
        # 否则远端 blob 与本地 commit 的 blob 不一致，pull 后会显示文件被修改。
        content = subprocess.check_output(
            ["git", "-C", LOCAL_ROOT, "show", f"HEAD:{path}"]
        )
        blob = api("POST", "/git/blobs", {
            "content": base64.b64encode(content).decode("ascii"),
            "encoding": "base64",
        })
        tree_entries.append({
            "path": path, "mode": "100644", "type": "blob", "sha": blob["sha"],
        })
        print(f"[2/5] blob {path} -> {blob['sha'][:10]} ({len(content)} bytes)")

    # 3. tree (delete entries use sha=None -> omit)
    new_entries = [e for e in tree_entries if e["sha"] is not None]
    tree = api("POST", "/git/trees", {"base_tree": base_tree, "tree": new_entries})
    print(f"[3/5] new tree = {tree['sha']}")

    # 4. commit
    commit = api("POST", "/git/commits", {
        "message": COMMIT_MSG,
        "tree": tree["sha"],
        "parents": [BASE_SHA],
    })
    print(f"[4/5] new commit = {commit['sha']}")

    # 5. update ref
    ref = api("PATCH", "/git/refs/heads/main", {
        "sha": commit["sha"],
        "force": True,  # 覆盖之前 CRLF 错误版本（eaea4f7），内容已用 LF 规范重建
    })
    print(f"[5/5] main ref -> {ref['object']['sha']}")
    print("PUSH_OK")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"PUSH_FAIL: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)
