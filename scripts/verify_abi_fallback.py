#!/usr/bin/env python3
"""验证 A2 兜底链：resolve_params_version(engine_revision=...) 与 fail-closed。"""
from __future__ import annotations
import sys, os
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "unicorn_poc", "native_probe"))
import gen_probe_config as g

REV = {
    "cone": "5aff3119480996ca014ec0f8d26d74db617b5852",
    "elements": "84dcb4fb93011a6a8f38d57bacb66edae565a1be",
    "fluffy_board": "241c87ad800beeab545ab867354d4683d5bfb6ce",
    "flutter_http_server": "5b81c6d615c395d70f7032763aa8e89f16fb2bdd",
    "squealer": "e064e756763c9e313c5b30cb6931ea18e360f1bf",
}
EXPECT = {"cone": 4, "elements": 8, "fluffy_board": 4,
          "flutter_http_server": 4, "squealer": 9}

ok = 0
for name, rev in REV.items():
    v, src = g.resolve_params_version(dart_version=None, tag="unstripped", engine_revision=rev)
    good = v == EXPECT[name]
    ok += good
    print("%-20s ABI=%d expect=%d %s" % (name, v, EXPECT[name], "OK" if good else "MISMATCH"))
print("resolve_params_version fallback: %d/%d correct" % (ok, len(REV)))

try:
    g.resolve_params_version(dart_version="9.9.9", tag="x")
    print("FAIL: 未拒绝（无版本无 commit）")
except ValueError:
    print("fail-closed OK: 无版本无 commit")

try:
    g.resolve_params_version(dart_version=None, engine_revision="deadbeef")
    print("FAIL: 未拒绝（无效 commit）")
except ValueError:
    print("fail-closed OK: 无效 commit")

sys.exit(0 if ok == len(REV) else 1)
