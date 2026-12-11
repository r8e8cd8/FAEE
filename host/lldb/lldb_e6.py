from __future__ import annotations

from pathlib import Path as _Path
_ROOT = _Path(__file__).resolve().parents[2]
# -*- coding: utf-8 -*-
# LLDB Python 回调：e6 字典补洞后 Dart_Invoke 仍 NSME 的取证
# 断点:
#   0x93f458  Library::Invoke        —— x0=&lib句柄 x1=&name句柄 x4=check_entrypoint x5=respect_reflectable
#   0x9362b0  Library::LookupEntry   —— x0=&lib句柄 x1=&name句柄
# 关键问题: VM 在 Lookup 时读到的 dictionary 指针是否 == 我们补洞的数组

import lldb

OFF_LINV = 0x93f458
OFF_LKUP = 0x9362b0

SYM_SO   = str(_ROOT / "host/ref/libflutter_symbols.so")
BIAS_TXT = str(_ROOT / "host/lldb/lld_bias.txt")

_g_bias = None
_g_cnt = {"linv": 0, "lkup": 0}


def _rd(proc, addr, size=8):
    err = lldb.SBError()
    data = proc.ReadMemory(addr, size, err)
    if err.Fail():
        return None
    return int.from_bytes(data, "little")


def _x(frame, name):
    v = frame.FindRegister(name)
    return v.GetValueAsUnsigned() if v.IsValid() else 0


def _heap_base(proc):
    bias = _g_bias
    if bias is None:
        return None
    sentinel = _rd(proc, bias + 0xaea1d0)
    if sentinel is None:
        return None
    return sentinel & 0xFFFFFFFF00000000


def _read_string(proc, base, full_ptr):
    """full tagged String ptr -> 内容 str 或 None"""
    if not full_ptr or not (full_ptr & 1):
        return None
    u = full_ptr - 1
    tags = _rd(proc, u, 4)
    if tags is None:
        return None
    cid = (tags >> 12) & 0xFFFFF
    ln = _rd(proc, u + 8, 4)
    if ln is None or cid != 94:
        return "<cid=%s>" % cid
    n = (ln >> 1)
    if n < 0 or n > 200:
        return "<len=%d>" % n
    err = lldb.SBError()
    data = proc.ReadMemory(u + 0x10, n, err)
    if err.Fail():
        return "<unreadable>"
    return "".join(chr(c) if 32 <= c < 127 else "?" for c in data)


def _lib_info(proc, lib_full):
    """Library full tagged ptr -> (dict_compressed, dict_size, slots, url)"""
    if not lib_full or not (lib_full & 1):
        return None
    base = _heap_base(proc)
    u = lib_full - 1
    dc = _rd(proc, u + 0x14, 4)
    info = {"lib": lib_full, "dict_c": dc}
    if dc is None:
        return info
    du = (base | dc) - 1
    info["dict_u"] = du
    dlen = _rd(proc, du + 0xC, 4)
    info["dlen"] = (dlen >> 1) if dlen is not None else None
    slots = []
    if info["dlen"] and info["dlen"] < 100:
        for i in range(info["dlen"] - 1):
            e = _rd(proc, du + 0x10 + 4 * i, 4)
            slots.append(e)
    info["slots"] = slots
    url_c = _rd(proc, u + 0xC, 4)
    if base is not None and url_c:
        info["url"] = _read_string(proc, base, base | url_c)
    return info


def _show_lib(proc, lib_full, tag):
    info = _lib_info(proc, lib_full)
    if not info:
        print("[%s] lib句柄无效: 0x%x" % (tag, lib_full or 0))
        return None
    print("  [%s] lib=0x%x url=%s" % (tag, info["lib"], info.get("url")))
    print("  [%s] dict_compressed=0x%x dict_arr=0x%x len=%d" % (
        tag, info["dict_c"] or 0, info.get("dict_u") or 0, info["dlen"] or -1))
    for i, e in enumerate(info["slots"] or []):
        base = _heap_base(proc)
        nm = None
        if e and (e & 1):
            fu = (base | e) - 1
            nc = _rd(proc, fu + 0x18, 4)
            if nc:
                nm = _read_string(proc, base, base | nc)
        print("    slot[%d] = 0x%x name=%s" % (i, e or 0, nm))
    return info


def on_linv(frame, bp_loc, internal_dict):
    _g_cnt["linv"] += 1
    if _g_cnt["linv"] > 6:
        return False
    th = frame.GetThread()
    proc = th.GetProcess()
    lib_h = _x(frame, "x0")          # &Library 句柄
    name_h = _x(frame, "x1")
    base = _heap_base(proc)
    lib_full = _x(frame, "x0")            # this = tagged ObjectPtr 直接传参
    name_ptr = _rd(proc, name_h + 8)      # wrapper: vtable@0 ptr_@8
    print("\n[LLDB][INVOKE] ===== Library::Invoke #%d =====" % _g_cnt["linv"])
    print("  name='%s'  check_entrypoint(x4)=%d  respect_reflectable(x5)=%d" % (
        _read_string(proc, base, name_ptr) if base else "?",
        _x(frame, "x4") & 1, _x(frame, "x5") & 1))
    _show_lib(proc, lib_full, "INVOKE")
    return False


def on_lkup(frame, bp_loc, internal_dict):
    _g_cnt["lkup"] += 1
    if _g_cnt["lkup"] > 10:
        return False
    th = frame.GetThread()
    proc = th.GetProcess()
    lib_h = _x(frame, "x0")
    name_h = _x(frame, "x1")
    base = _heap_base(proc)
    lib_full = _x(frame, "x0")            # this = tagged ObjectPtr 直接传参
    name_ptr = _rd(proc, name_h + 8)      # wrapper: vtable@0 ptr_@8
    print("\n[LLDB][LKUP] ===== Library::LookupEntry #%d =====" % _g_cnt["lkup"])
    print("  name='%s' name_ptr=0x%x" % (
        _read_string(proc, base, name_ptr) if base else "?", name_ptr or 0))
    info = _show_lib(proc, lib_full, "LKUP")
    # 读名字字符串头部的 hash（HASH_IN_OBJECT_HEADER: hash 在 untag+4）
    if base and name_ptr and (name_ptr & 1):
        h = _rd(proc, name_ptr - 1 + 4, 4)
        print("  name.header_hash=%s  hash%%dict_size=%s" % (
            ("0x%x" % h) if h else "?",
            ((h >> 1) % (info["dlen"] - 1)) if (h and info and info["dlen"]) else "?"))
    return False


OFF_HASHCMP = 0x936498   # LookupEntry 内: 两次 String::Hash 之后, cmp x23(entry_name hash), x0(name hash)


def on_hashcmp(frame, bp_loc, internal_dict):
    _g_cnt["hc"] = _g_cnt.get("hc", 0) + 1
    if _g_cnt["hc"] > 3:
        bp = bp_loc.GetBreakpoint()
        bp.GetTarget().BreakpointDelete(bp.GetID())
        print("[LLDB][HASHCMP] 命中超限，断点删除")
        return False
    th = frame.GetThread()
    proc = th.GetProcess()
    h_entry = _x(frame, "x23")
    h_name = _x(frame, "x0")
    base = _heap_base(proc)
    # x22 = entry_name wrapper, x20 = name wrapper -> ptr_ 在 +8
    en_ptr = _rd(proc, _x(frame, "x22") + 8)
    nm_ptr = _rd(proc, _x(frame, "x20") + 8)
    en_s = _read_string(proc, base, en_ptr) if base else "?"
    nm_s = _read_string(proc, base, nm_ptr) if base else "?"
    print("[LLDB][HASHCMP] #%d entry_name='%s'(h=0x%x) vs name='%s'(h=0x%x) -> %s" % (
        _g_cnt["hc"], en_s, h_entry, nm_s, h_name,
        "MATCH" if h_entry == h_name else "HASH-MISMATCH"))
    return False


OFF_AV = 0x93f758   # Library::Invoke 内: AreValidArguments 返回点, w0=结果, x26=function wrapper


def on_av(frame, bp_loc, internal_dict):
    _g_cnt["av"] = _g_cnt.get("av", 0) + 1
    if _g_cnt["av"] > 6:
        bp = bp_loc.GetBreakpoint()
        bp.GetTarget().BreakpointDelete(bp.GetID())
        print("[LLDB][AV] 命中超限，断点删除")
        return False
    th = frame.GetThread()
    proc = th.GetProcess()
    base = _heap_base(proc)
    fn_ptr = _rd(proc, _x(frame, "x26") + 8)
    nm = None
    if fn_ptr and (fn_ptr & 1):
        nc = _rd(proc, fn_ptr - 1 + 0x18, 4)
        if nc:
            nm = _read_string(proc, base, base | nc)
    w0 = _x(frame, "x0") & 1
    nfixed = nopt = -1
    if fn_ptr and (fn_ptr & 1):
        sig = _rd(proc, fn_ptr - 1 + 0x20, 4)       # Function.signature @+0x20 (compressed)
        sig_cid = None
        if sig and (sig & 1):
            base2 = base
            sobj = (base2 | sig) - 1
            stags = _rd(proc, sobj, 4)
            sig_cid = (stags >> 12) & 0xFFFFF if stags else None
            # WSR 解包: cid=16 WeakSerializationReference -> payload@+0xc
            target = sig
            if sig_cid == 16:
                inner = _rd(proc, sobj + 0xc, 4)
                if inner and (inner & 1):
                    target = inner
                    sobj = (base2 | inner) - 1
                    stags = _rd(proc, sobj, 4)
                    sig_cid = (stags >> 12) & 0xFFFFF if stags else None
            if sig_cid == 50:   # FunctionType
                packed = _rd(proc, sobj + 0x30, 4)
                if packed is not None:
                    nfixed = (packed >> 2) & 0x3FFF
                    nopt = (packed >> 16) & 0x3FFF
        print("    [sig] raw=%s cid=%s" % (("0x%x" % sig) if sig else "null", sig_cid))
    print("[LLDB][AV] #%d AreValidArguments(%s) = %d  (num_fixed=%s num_optional=%s)" % (
        _g_cnt["av"], nm, w0, nfixed, nopt))
    return False


def attach_after_dlopen(debugger=None, args=None, result=None, internal_dict=None):
    global _g_bias
    if debugger is None:
        debugger = lldb.debugger
    dbg = debugger
    dbg.HandleCommand("platform get-file /data/local/tmp/faee/lld_bias.txt " + BIAS_TXT)
    with open(BIAS_TXT) as f:
        _g_bias = int(f.read().strip(), 16)
    print("[LLDB][ATTACH] bias(flutter) = 0x%x" % _g_bias)
    dbg.HandleCommand("target modules add " + SYM_SO)
    dbg.HandleCommand("target modules load --file libflutter_symbols.so --slide 0x%x" % _g_bias)
    target = dbg.GetSelectedTarget()
    plan = [("linv", OFF_LINV, on_linv),
            ("lkup", OFF_LKUP, on_lkup),
            ("hashcmp", OFF_HASHCMP, on_hashcmp),
            ("av", OFF_AV, on_av)]
    for name, off, cb in plan:
        bp = target.BreakpointCreateByAddress(_g_bias + off)
        bp.SetScriptCallbackFunction(__name__ + "." + cb.__name__)
        print("[LLDB][ATTACH] BP %-5s load=0x%x (file+0x%x)" % (name, _g_bias + off, off))


def __lldb_init_module(debugger, internal_dict):
    print("[LLDB] lldb_e6.py loaded (callbacks: linv/lkup)")
