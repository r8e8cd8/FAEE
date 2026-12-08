"""把 IDA Pro 的函数表导出为 FAEE 可读的 JSON（faee.static_functions/v1）。

用途：静态分析在 IDA 里做，FAEE 直接拿 IDA 给出的函数名和起止地址，在这个基础上做动态调试
（按函数名定位、列反汇编、在任意指令上下断点、执行到那里停下看现场）。
FAEE 不需要也不应该自己再猜一遍函数边界。

在 IDA 里运行（载入 libapp.so，选 ARM64 小端处理器后）：
    File > Script file... 选择本脚本            # 导出全部函数
    或在 IDA Python 控制台：
    >>> exec(open(r"<path>/ida_export_functions.py").read()); main()

命令行（批量/无人值守）：
    idat64 -A -c -o"libapp.i64" -parm -Lida.log libapp.so
    idat64 -A -S"<path>/ida_export_functions.py --out functions.json" libapp.i64

可选环境变量：
    FAEE_OUT     输出路径（默认：<被分析文件所在目录>/<文件名>.faee_functions.json）
    FAEE_MODULE  写进 JSON 的模块名（默认取输入文件名）
    FAEE_MAX     每个函数最多导出多少条指令（默认 0 = 不导出指令，只导出函数表）

⚠ 本脚本在无 IDA 的环境里写成，尚未在真实 IDA 中运行验证；首次使用请先在小样本上核对
  导出的函数名/起止地址与 IDA 界面一致。

输出格式：
{
  "schema": "faee.static_functions/v1",
  "module": "libapp.so",
  "tool": {"name": "IDA Pro", "version": "…"},
  "imagebase": "0x0",
  "functions": [
    {"name": "…", "start": "0x3d66c8", "end": "0x3d66e0", "size": 24,
     "calls": [{"site": "0x3d66d4", "target": "0x3d6710"}]}
  ]
}
地址均为 IDA 映像内的虚拟地址；FAEE 侧加上模块基址使用。
"""
from __future__ import annotations
import json
import os
import sys


def main(out_path=None, max_insns=0):
    try:
        import idaapi
        import ida_funcs
        import ida_nalt
        import idautils
        import idc
    except ImportError:
        sys.stderr.write("ida_export_functions: 本脚本只能在 IDA 的 Python 环境里运行\n")
        return 1

    idaapi.auto_wait()   # 等自动分析完成

    args = idc.ARGV[1:] if hasattr(idc, "ARGV") else []
    if out_path is None:
        for i, a in enumerate(args):
            if a == "--out" and i + 1 < len(args):
                out_path = args[i + 1]
            if a == "--max" and i + 1 < len(args):
                max_insns = int(args[i + 1], 0)
    if out_path is None:
        out_path = os.environ.get("FAEE_OUT")
    env_max = os.environ.get("FAEE_MAX")
    if env_max:
        max_insns = int(env_max, 0)

    input_path = ida_nalt.get_input_file_path()
    module = os.environ.get("FAEE_MODULE") or os.path.basename(input_path)
    if out_path is None:
        out_path = os.path.join(
            os.path.dirname(input_path) or ".",
            os.path.basename(input_path) + ".faee_functions.json")

    functions = []
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        if f is None:
            continue
        rec = {
            "name": ida_funcs.get_func_name(ea) or ("sub_%X" % ea),
            "start": hex(f.start_ea),
            "end": hex(f.end_ea),
            "size": f.end_ea - f.start_ea,
        }
        calls = []
        heads = list(idautils.Heads(f.start_ea, f.end_ea))
        for h in heads:
            mnem = (idc.print_insn_mnem(h) or "").lower()
            if mnem in ("bl", "blr"):
                calls.append({"site": hex(h), "kind": mnem,
                              "operand": idc.print_operand(h, 0)})
        if calls:
            # 直接调用给出目标地址；blr 的目标是寄存器，运行时才知道
            for c in calls:
                if c["kind"] == "bl":
                    t = idc.get_operand_value(int(c["site"], 16), 0)
                    if t:
                        c["target"] = hex(t)
            rec["calls"] = calls
        if max_insns > 0:
            insns = []
            for h in heads[:max_insns]:
                insns.append({
                    "addr": hex(h),
                    "bytes": (idc.get_bytes(h, idc.get_item_size(h)) or b"").hex(),
                    "mnemonic": idc.print_insn_mnem(h) or "",
                    "operands": idc.print_operands(h) or "",
                })
            rec["insns"] = insns
        functions.append(rec)

    doc = {
        "schema": "faee.static_functions/v1",
        "module": module,
        "tool": {"name": "IDA Pro", "version": idaapi.get_kernel_version()},
        "imagebase": hex(idaapi.get_imagebase()),
        "functions": functions,
    }
    with open(out_path, "w", encoding="utf-8") as fp:
        json.dump(doc, fp, ensure_ascii=False, indent=1)
    sys.stderr.write("ida_export_functions: %d functions -> %s\n" % (len(functions), out_path))
    return 0


if __name__ == "__main__":
    main()
