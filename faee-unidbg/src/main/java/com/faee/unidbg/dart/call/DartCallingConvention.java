package com.faee.unidbg.dart.call;

/**
 * Dart AOT ARM64 调用约定（步骤 11）。目前只收录已经由真机对照验证过的约定，
 * 未验证的约定一律不提供，防止「按 C 约定臆测」。
 *
 * SMI_STACK_ARG_0（E24 ddg 真机验证，BilldDesk Dart 3.10.8）：
 *   - x15 = Dart SP（指向参数槽）
 *   - 参数 0 = Smi 编码 int，位于 [x15]（进入函数后经 [x29,#0x10] 取）
 *   - 返回值 x0 = Smi 编码 int（小整数不走 boxing）
 *   - x26 = THR（线程状态；[x26+0x48] 栈阈值必须 < x15 才走快路径）
 *   - LR 指向停靠页，函数 ret 后落到停靠页
 */
public enum DartCallingConvention {
    SMI_STACK_ARG_0("smi-stack-arg0");

    public final String id;

    DartCallingConvention(String id) {
        this.id = id;
    }

    public static DartCallingConvention of(String id) {
        for (DartCallingConvention c : values()) {
            if (c.id.equals(id)) {
                return c;
            }
        }
        throw new IllegalArgumentException("未经验证的调用约定: " + id
                + "（只支持 " + SMI_STACK_ARG_0.id + "，其余约定必须先经真机对照验证）");
    }
}
