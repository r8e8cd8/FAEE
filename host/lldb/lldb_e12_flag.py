from __future__ import annotations

from pathlib import Path as _Path
_ROOT = _Path(__file__).resolve().parents[2]
# -*- coding: utf-8 -*-
# E12 实验：在 Dart_Initialize 前把 FLAG_interpret_irregexp 置 1
# 依据: object.cc:27610  if (!FLAG_interpret_irregexp) { CreateSpecializedFunction... }
# 目的: 跳过 regexp.cc:5549 的 CreateSpecializedFunction -> object.cc:9223 UNREACHABLE
# 边界: 仅改 VM 运行时 bool flag，不改代码、不伪造任何对象/签名/元数据

import lldb

BIAS_TXT = str(_ROOT / "host/lldb/lld_bias.txt")
FLAG_OFF = 0xaf5170


def patch_irregexp():
    dbg = lldb.debugger
    target = dbg.GetSelectedTarget()
    proc = target.GetProcess()
    if not proc.IsValid():
        print("[E12-FLAG] no valid process")
        return
    # 关键：先从设备拉取当前进程的 bias（主机文件可能是上一次会话的旧值）
    dbg.HandleCommand("platform get-file /data/local/tmp/faee/lld_bias.txt " + BIAS_TXT)
    with open(BIAS_TXT, "r") as f:
        bias = int(f.read().strip(), 16)
    addr = bias + FLAG_OFF
    err = lldb.SBError()
    old = proc.ReadMemory(addr, 1, err)
    if err.Fail():
        print("[E12-FLAG] read failed: %s" % err.GetCString())
        return
    err = lldb.SBError()
    ok = proc.WriteMemory(addr, b"\x01", err)
    if err.Fail() or not ok:
        print("[E12-FLAG] write failed: %s" % err.GetCString())
        return
    err = lldb.SBError()
    new = proc.ReadMemory(addr, 1, err)
    print("[E12-FLAG] FLAG_interpret_irregexp @ 0x%x: %d -> %d" % (addr, old[0], new[0]))


if __name__ == "__main__":
    print("[E12-FLAG] lldb_e12_flag.py loaded")
