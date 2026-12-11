from __future__ import annotations

from pathlib import Path as _Path
_ROOT = _Path(__file__).resolve().parents[2]
# -*- coding: utf-8 -*-
# LLDB Python 回调脚本：E4 根因定位
# 断点（file/bias 相对偏移，libflutter.so，Dart 3.11.5 / LocalSend v1.19.0）：
#   0x0a1de38  Dart_CreateIsolateGroup        —— 标记 app 快照反序列化开始
#   0x08dd8a8  Deserializer::EndInstructions  —— 关键：instructions_table_ 是否为 null
#   0x0934ca8  GrowableObjectArray::New       —— EndInstructions 内部建表调用
#   0x0955dbc  ReversePc::Lookup              —— 崩溃路径
# 所有回调 return False = 自动继续，不打断运行。

import lldb

OFF_CIG        = 0x0a1de38
OFF_EI         = 0x08dd8a8
OFF_EI_RET     = 0x08dd9ac  # EndInstructions 正常返回路径（非早退 ret @0x8dd8ec）
OFF_EI_ALLOC   = 0x08dda2c  # EndInstructions 内联 Object::Allocate 调用点
OFF_GOA        = 0x0934ca8
OFF_LOOKUP     = 0x0955dbc
OFF_POSTLOOKUP = 0x907274   # LinkNativeCall+0x1ac: bl ReversePc::Lookup 之后
OFF_LINKNATIVE = 0x9070c8   # NativeEntry::LinkNativeCall

# 已知符号（file offset -> name），来自 faee_host.c VM_SYMS + 前期逆向
SYMS = [
    (0x0a1a72c, "Dart_Initialize"),
    (0x0a1de38, "Dart_CreateIsolateGroup"),
    (0x0a1eacc, "Dart_CurrentIsolate"),
    (0x0a1ebf8, "Dart_EnterIsolate"),
    (0x0a1ed4c, "Dart_ExitIsolate"),
    (0x0a1e694, "Dart_ShutdownIsolate"),
    (0x0a2057c, "Dart_EnterScope"),
    (0x0a207dc, "Dart_ExitScope"),
    (0x0a1ee60, "Dart_IsolateMakeRunnable"),
    (0x0a2c430, "Dart_Invoke"),
    (0x0a3212c, "Dart_LookupLibrary"),
    (0x0a308a8, "Dart_RootLibrary"),
    (0x0a31cf8, "Dart_LibraryUrl"),
    (0x0a30b98, "Dart_GetClass"),
    (0x0a24634, "Dart_NewStringFromCString"),
    (0x0a232cc, "Dart_NewInteger"),
    (0x0a24fac, "Dart_StringToCString"),
    (0x0a23b50, "Dart_IntegerToInt64"),
    (0x0a242fc, "Dart_BooleanValue"),
    (0x0a15e7c, "Dart_IsError"),
    (0x0a16948, "Dart_GetError"),
    (0x0a20ae0, "Dart_IsNull"),
    (0x0a2d400, "Dart_GetField"),
    (0x0a2cd7c, "Dart_InvokeClosure"),
    (0x0a25a24, "Dart_NewList"),
    (0x955dbc, "ReversePc::Lookup"),
    (0x8dd8a8, "Deserializer::EndInstructions"),
    (0x934ca8, "GrowableObjectArray::New"),
]


def _sym_for(file_off):
    best = ("?", 0)
    for off, name in SYMS:
        if off <= file_off and off > best[1]:
            best = (name, off)
    if best[1]:
        return "%s+0x%x" % (best[0], file_off - best[1])
    return "file+0x%x" % file_off

_g_bias = None
_g_cnt = {"ei": 0, "goa": 0, "lookup": 0}


def flutter_bias(target):
    global _g_bias
    if _g_bias is not None:
        return _g_bias
    try:
        mod = target.module["libflutter.so"]
        if mod and mod.IsValid():
            _g_bias = mod.GetSectionAtIndex(0).GetLoadAddress(target)
    except Exception:
        pass
    return _g_bias


def _frame_info(frame):
    fa = frame.GetPCAddress().GetFileAddress()
    fn = frame.GetFunctionName()
    if not fn:
        sym = frame.GetSymbol()
        fn = sym.GetName() if sym and sym.GetName() else "?"
    if fa and fa >= _g_bias and _g_bias:
        return "#%s  [off 0x%x -> %s]" % (fn, fa - _g_bias, _sym_for(fa - _g_bias))
    return "#%s  [file+0x%x]" % (fn, fa)


def _bt(thread, n=4):
    out = []
    for i in range(min(n, thread.GetNumFrames())):
        f = thread.GetFrameAtIndex(i)
        out.append("    #%d %s" % (i, _frame_info(f)))
    return "\n".join(out)


def _rd(proc, addr, size=8):
    err = lldb.SBError()
    data = proc.ReadMemory(addr, size, err)
    if err.Fail():
        return None
    return int.from_bytes(data, "little")


def _x(frame, name):
    v = frame.FindRegister(name)
    return v.GetValueAsUnsigned() if v.IsValid() else 0


def on_cig(frame, bp_loc, internal_dict):
    print("\n[LLDB][CIG] ===== Dart_CreateIsolateGroup entered =====")
    print(_bt(frame.GetThread(), 3))
    return False


def _walk_group(proc, thread_ptr):
    """Thread* → Isolate(+0x680) → Group(+0x20=OS) → OS+0x800"""
    if not thread_ptr:
        return None
    iso = _rd(proc, thread_ptr + 0x0)      # Thread 第一个成员尝试直接读
    # 保守做法：扫描 Thread 前 0x400 字节找 C++ 堆指针（0xb400007 开头）作为 isolate 候选
    data = proc.ReadMemory(thread_ptr, 0x400, lldb.SBError())
    if not data:
        return None
    iso = None
    for off in range(0, 0x400, 8):
        v = int.from_bytes(data[off:off + 8], "little")
        if (v >> 48) == 0xB400 and v & 0xFFF == 0:   # scudo tagged ptr, 对齐
            iso = v
            break
    if iso is None:
        return None
    grp = _rd(proc, iso + 0x680)
    os_ = _rd(proc, grp + 0x20) if grp else None
    tables = _rd(proc, os_ + 0x800) if os_ else None
    return {"iso": iso, "iso_off": off, "grp": grp, "os": os_, "tables": tables}


def on_ei(frame, bp_loc, internal_dict):
    _g_cnt["ei"] += 1
    th = frame.GetThread()
    proc = th.GetProcess()
    des = _x(frame, "x0")
    slot = _rd(proc, des + 0xB0)
    ptr = _rd(proc, slot + 8) if slot else None
    bias = flutter_bias(th.GetProcess().GetTarget())
    sentinel = _rd(proc, bias + 0xaea1d0)
    print("\n[LLDB][EI] ===== Deserializer::EndInstructions hit #%d =====" % _g_cnt["ei"])
    print("    this=0x%x  slot=[this+0xb0]=%s" % (des, ("0x%x" % slot) if slot else "null"))
    print("    instructions_table_=[slot+8] = %s" % (("0x%x" % ptr) if ptr is not None else "UNREADABLE"))
    print("    null判据 [bias+0xaea1d0] = %s   %s" % (
        ("0x%x" % sentinel) if sentinel is not None else "UNREADABLE",
        "<-- 相等 → 早退不注册！" if (ptr is not None and sentinel is not None and ptr == sentinel) else ""))
    # thread 链路
    thr = _rd(proc, des + 0x58)
    w = _walk_group(proc, thr) if thr else None
    if w:
        print("    thread=[this+0x58]=0x%x → isolate=[thr+0x%x]=0x%x group=[iso+0x680]=0x%x os=[grp+0x20]=0x%x" % (
            thr, w["iso_off"], w["iso"], w["grp"] or 0, w["os"] or 0))
        print("    该线程当前 group 的 [os+0x800] = %s" % (("0x%x" % w["tables"]) if w["tables"] else "NULL ← 未注册!"))
    print(_bt(th, 4))
    return False


def on_goa(frame, bp_loc, internal_dict):
    _g_cnt["goa"] += 1
    if _g_cnt["goa"] > 400:
        bp = bp_loc.GetBreakpoint()
        bp.GetTarget().BreakpointDelete(bp.GetID())
        print("[LLDB][GOA] 命中超 400，断点已自动删除（后续不再跟踪）")
        return False
    if _g_cnt["goa"] > 200:      # 防刷屏
        return False
    th = frame.GetThread()
    print("[LLDB][GOA] GrowableObjectArray::New #%d  thread=0x%x x1=0x%x x2(space)=0x%x" % (
        _g_cnt["goa"], _x(frame, "x0"), _x(frame, "x1"), _x(frame, "x2")))
    if _g_cnt["goa"] <= 5:
        print(_bt(th, 3))
    return False


def on_lookup(frame, bp_loc, internal_dict):
    _g_cnt["lookup"] += 1
    if _g_cnt["lookup"] <= 5:
        print("\n[LLDB][LOOKUP] ReversePc::Lookup #%d  x0(group)=0x%x x1(pc)=0x%x x2=0x%x" % (
            _g_cnt["lookup"], _x(frame, "x0"), _x(frame, "x1"), _x(frame, "x2")))
    return False


def _obj_dump(proc, tag, tagged_ptr, n=0x40):
    """dump untagged object 内存"""
    if not tagged_ptr or (tagged_ptr & 1) == 0:
        print("  %s = 0x%x  (非堆对象指针: %s)" % (tag, tagged_ptr,
              "null" if tagged_ptr == 0 else "Smi或其他"))
        return None
    base = tagged_ptr - 1
    data = proc.ReadMemory(base, n, lldb.SBError())
    if data is None or len(data) < n:
        print("  %s = 0x%x  (READ FAIL @0x%x)" % (tag, tagged_ptr, base))
        return None
    tags = int.from_bytes(data[0:4], "little")
    cid = (tags >> 12) & 0xFFFFF
    words = [int.from_bytes(data[i:i + 8], "little") for i in range(0, n, 8)]
    print("  %s = 0x%x  cid=0x%x(%d)  words[0..7]: %s" % (
        tag, tagged_ptr, cid, cid, " ".join("%016x" % w for w in words)))
    return base, cid, words


def on_postlookup(frame, bp_loc, internal_dict):
    """LinkNativeCall 内 bl ReversePc::Lookup 返回后：x0=查到的 Code, x21=caller StackFrame*"""
    _g_cnt["post"] = _g_cnt.get("post", 0) + 1
    if _g_cnt["post"] > 8:
        return False
    th = frame.GetThread()
    proc = th.GetProcess()
    code_ptr = _x(frame, "x0")
    sf = _x(frame, "x21")
    pc = _rd(proc, sf + 0x18)
    print("\n[LLDB][POSTLOOKUP] #%d  Lookup 返回 Code=0x%x  StackFrame*=0x%x  pc=%s" % (
        _g_cnt["post"], code_ptr, sf, ("0x%x" % pc) if pc else "null"))
    if code_ptr:
        _obj_dump(proc, "code_obj", code_ptr)
        # Code.function_ 在 untagged +0x38（tagged +0x39? 反汇编 ldur x1,[x8,#0x37] tagged → untag+0x38）
        fn = _rd(proc, code_ptr - 1 + 0x38)
        print("  code.function_(untag+0x38) = %s" % (("0x%x" % fn) if fn else "null"))
        if fn:
            _obj_dump(proc, "function_obj", fn)
    # StackFrame → Isolate → IsolateGroup → ObjectStore → instructions_tables
    iso = _rd(proc, sf + 0x20)
    grp = _rd(proc, iso + 0x680) if iso else None
    os = _rd(proc, grp + 0x20) if grp else None
    tables = _rd(proc, os + 0x800) if os else None
    print("  isolate=0x%x  group=[iso+0x680]=0x%x  os=[grp+0x20]=0x%x" % (
        iso or 0, grp or 0, os or 0))
    print("  instructions_tables=[os+0x800] = %s" % (("0x%x" % tables) if tables else "null"))
    if tables and (tables & 1):
        t = _obj_dump(proc, "tables(GOA)", tables)
        if t:
            base, cid, words = t
            ln = int.from_bytes(proc.ReadMemory(base + 0xC, 4, lldb.SBError()) or b"\0\0\0\0", "little")
            print("    GOA.length = Smi(%d)" % (ln >> 1))
            data_arr = words[2]  # untag+0x10 = words[2] (data_)
            if data_arr:
                _obj_dump(proc, "tables.data(Array)", data_arr, 0x30)
                # data[0] = 第一个 InstructionsTable（compressed 数组元素 4 字节）
                d = proc.ReadMemory(data_arr - 1 + 0x10, 0x20, lldb.SBError())
                if d:
                    for k in range(4):
                        e = int.from_bytes(d[k * 4:k * 4 + 4], "little")
                        print("    data[%d] (compressed32) = 0x%x" % (k, e))
                        if e and (e & 1):
                            _obj_dump(proc, "  IT[%d]" % k, e, 0x30)
    # VM 组对照：Dart::vm_isolate_ @ bias+0xaf8868
    bias = flutter_bias(frame.GetThread().GetProcess().GetTarget())
    vm_iso = _rd(proc, bias + 0xaf8868)
    if vm_iso:
        vm_grp = _rd(proc, vm_iso + 0x38)
        vm_os = _rd(proc, vm_grp + 0x20) if vm_grp else None
        vm_t = _rd(proc, vm_os + 0x800) if vm_os else None
        print("  VM对照: vm_isolate=0x%x vm_group=0x%x vm_os=0x%x vm_tables=%s" % (
            vm_iso, vm_grp or 0, vm_os or 0, ("0x%x" % vm_t) if vm_t else "null"))
    return False


SYM_SO   = str(_ROOT / "host/ref/libflutter_symbols.so")
BIAS_TXT = str(_ROOT / "host/lldb/lld_bias.txt")


def attach_after_dlopen(debugger=None, args=None, result=None, internal_dict=None):
    """在 host FAEE_LLD SIGTRAP 停止后调用：
    1) platform get-file 读回 bias
    2) target modules add 带符号的 libflutter_symbols.so 并设置 slide
    3) 按绝对地址安装全部断点"""
    global _g_bias
    if debugger is None:
        debugger = lldb.debugger
    dbg = debugger
    dbg.HandleCommand("platform get-file /data/local/tmp/faee/lld_bias.txt " + BIAS_TXT)
    with open(BIAS_TXT) as f:
        _g_bias = int(f.read().strip(), 16)
    print("[LLDB][ATTACH] bias(flutter) = 0x%x" % _g_bias)

    # 加载带符号模块（UUID 匹配时应自动作为 libflutter.so 的符号源）
    dbg.HandleCommand("target modules add " + SYM_SO)
    dbg.HandleCommand("target modules load --file libflutter_symbols.so --slide 0x%x" % _g_bias)
    target = dbg.GetSelectedTarget()
    symmod = target.module["libflutter_symbols.so"]
    ok = symmod and symmod.IsValid()
    print("[LLDB][ATTACH] symbols module loaded: %s" % ("OK" if ok else "FAIL"))

    plan = [("cig", OFF_CIG, on_cig),
            ("ei", OFF_EI, on_ei),
            ("eiret", OFF_EI_RET, on_eiret),
            ("eialloc", OFF_EI_ALLOC, on_alloc),
            ("lookup", OFF_LOOKUP, on_lookup),
            ("postlookup", OFF_POSTLOOKUP, on_postlookup)]
    for name, off, cb in plan:
        bp = target.BreakpointCreateByAddress(_g_bias + off)
        bp.SetScriptCallbackFunction(__name__ + "." + cb.__name__)
        print("[LLDB][ATTACH] BP %-10s load=0x%x (file+0x%x) locations=%d" % (name, _g_bias + off, off, bp.GetNumLocations()))
    # 验证符号可用性
    if ok:
        addr = lldb.SBAddress(OFF_LOOKUP, symmod)
        s = symmod.ResolveSymbolContextForAddress(addr, lldb.eSymbolContextSymbol)
        if s.symbol and s.symbol.GetName():
            print("[LLDB][ATTACH] 符号验证: file+0x%x -> %s" % (OFF_LOOKUP, s.symbol.GetName()))


def on_eiret(frame, bp_loc, internal_dict):
    """EndInstructions 正常返回路径：如果命中说明没有早退，检查注册结果"""
    _g_cnt["eiret"] = _g_cnt.get("eiret", 0) + 1
    th = frame.GetThread()
    proc = th.GetProcess()
    des = _x(frame, "x19")            # 0x8dd8f0: mov x19, x0 (this)
    thr = _rd(proc, des + 0x58) if des else None
    w = _walk_group(proc, thr) if thr else None
    print("\n[LLDB][EI-RET] EndInstructions 正常返回 #%d (this=0x%x)" % (_g_cnt["eiret"], des or 0))
    if w:
        print("    thread→isolate=0x%x group=0x%x os=0x%x → [os+0x800] = %s %s" % (
            w["iso"], w["grp"] or 0, w["os"] or 0,
            ("0x%x" % w["tables"]) if w["tables"] else "NULL",
            "<-- 已注册!" if w["tables"] else ""))
    else:
        print("    thread 链路解析失败 thread=0x%x" % (thr or 0))
    return False


def on_alloc(frame, bp_loc, internal_dict):
    _g_cnt["alloc"] = _g_cnt.get("alloc", 0) + 1
    print("[LLDB][EI-ALLOC] EndInstructions 越过 null 检查，分配 GOA #%d" % _g_cnt["alloc"])
    return False


def install(debugger=None, args=None, result=None, internal_dict=None):
    """在 libflutter.so 加载事件停止后调用：安装全部断点（幂等）"""
    global _g_bias
    if _g_bias is not None:
        print("[LLDB][INSTALL] 已安装过，跳过")
        return
    if debugger is None:
        debugger = lldb.debugger
    target = debugger.GetSelectedTarget()
    proc = target.process
    mod = target.module["libflutter.so"]
    if not mod or not mod.IsValid():
        # 回退：按文件名子串搜索
        for i in range(target.GetNumModules()):
            m = target.GetModuleAtIndex(i)
            nm = m.GetFileSpec().GetFilename() or ""
            if "libflutter" in nm:
                mod = m
                break
    if not mod or not mod.IsValid():
        print("[LLDB][INSTALL] FAIL: 未找到 libflutter.so 模块（已加载 %d 个模块）" % target.GetNumModules())
        for i in range(min(target.GetNumModules(), 20)):
            m = target.GetModuleAtIndex(i)
            print("    mod[%d] = %s" % (i, m.GetFileSpec().GetFilename()))
        return
    _g_bias = mod.GetSectionAtIndex(0).GetLoadAddress(target)
    print("[LLDB][INSTALL] libflutter.so bias=0x%x" % _g_bias)
    plan = [("cig", OFF_CIG, on_cig),
            ("ei", OFF_EI, on_ei),
            ("goa", OFF_GOA, on_goa),
            ("lookup", OFF_LOOKUP, on_lookup),
            ("postlookup", OFF_POSTLOOKUP, on_postlookup)]
    for name, off, cb in plan:
        bp = target.BreakpointCreateByAddress(_g_bias + off)
        bp.SetScriptCallbackFunction(__name__ + "." + cb.__name__)
        print("[LLDB][INSTALL] BP %-6s load=0x%x (file+0x%x) locations=%d" % (name, _g_bias + off, off, bp.GetNumLocations()))


def inspect_crash(debugger=None, args=None, result=None, internal_dict=None):
    """在 SIGSEGV 停止后调用：全栈回溯 + 寄存器 + 关键内存"""
    if debugger is None:
        debugger = lldb.debugger
    target = debugger.GetSelectedTarget()
    proc = target.process
    th = proc.GetSelectedThread()
    bias = flutter_bias(target)
    print("\n" + "=" * 60)
    print("CRASH INSPECTION")
    print("=" * 60)
    print("stop reason: %s" % th.GetStopDescription(300))
    n = th.GetNumFrames()
    print("backtrace (%d frames):" % n)
    for i in range(min(n, 15)):
        f = th.GetFrameAtIndex(i)
        print("  #%d %s  load_pc=0x%x" % (i, _frame_info(f), f.GetPC()))
    f0 = th.GetFrameAtIndex(0)
    print("registers:")
    for r in ("pc", "lr", "sp", "fp", "x0", "x1", "x2", "x3", "x8", "x9",
              "x10", "x11", "x12", "x13", "x19", "x20", "x21", "x22"):
        v = f0.FindRegister(r)
        if v.IsValid():
            print("  %-4s = 0x%x  (file+0x%x)" % (r, v.GetValueAsUnsigned(), v.GetValueAsUnsigned() - bias))
    # 崩溃现场常见指针解引用
    print("key memory probes:")
    for r in ("x0", "x10", "x12", "x1"):
        a = _x(f0, r)
        v = _rd(proc, a)
        v2 = _rd(proc, a + 8)
        s1 = "UNMAPPED" if v is None else "0x%x" % v
        s2 = "-" if v2 is None else "0x%x" % v2
        print("  [%s] (0x%x) = %s  |  +8 = %s" % (r, a, s1, s2))
    print("=" * 60)


def __lldb_init_module(debugger, internal_dict):
    print("[LLDB] lldb_e4.py loaded (callbacks: cig/ei/goa/lookup + install/inspect_crash)")
