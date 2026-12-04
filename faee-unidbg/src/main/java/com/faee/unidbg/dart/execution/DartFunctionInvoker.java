package com.faee.unidbg.dart.execution;

import com.faee.unidbg.dart.call.DartArgumentMarshaller;
import com.faee.unidbg.dart.call.DartCallingConvention;
import com.faee.unidbg.dart.call.DartReturnValueReader;
import com.faee.unidbg.dart.function.FunctionDescriptor;
import com.faee.unidbg.snapshot.SnapshotMemoryMapper;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import unicorn.Arm64Const;

import java.util.ArrayList;
import java.util.List;

/**
 * Dart 函数调用器（步骤 12）。
 * 接收 FunctionDescriptor → 校验代码地址在已映射模块内 → 准备调用现场 → 执行 →
 * 捕获异常/返回值/外部调用 → 统一结果。
 * 步骤 13 原则：不为未实现的 Runtime Entry 提供空 Stub；外部调用必须显式记录并上报。
 */
public final class DartFunctionInvoker {

    /** 最大指令数保护（无限循环/递归防线）。 */
    public static final long DEFAULT_MAX_INSNS = 100_000;

    private final DartExecutionContext ctx;

    public DartFunctionInvoker(DartExecutionContext ctx) {
        this.ctx = ctx;
    }

    /** 校验函数入口确实落在已映射的模块区间内。 */
    public void validate(FunctionDescriptor fn) {
        long entry = ctx.moduleBase + fn.entryVaddr;
        if (!ctx.mapper.isMapped(entry)) {
            throw new DartExecutionException(String.format(
                    "函数 %s 入口 0x%x（%s+0x%x）不在已映射内存中——先恢复快照并映射模块",
                    fn.name, entry, fn.module, fn.entryVaddr));
        }
        if (fn.paramCount != 1 || fn.callingConvention == null
                || DartCallingConvention.of(fn.callingConvention) != DartCallingConvention.SMI_STACK_ARG_0) {
            throw new DartExecutionException("当前仅支持 " + DartCallingConvention.SMI_STACK_ARG_0.id
                    + " 单 Smi 参数约定（" + fn.name + " 是 " + fn.callingConvention + "）");
        }
    }

    /**
     * THR 栈阈值受控补丁：[THR+0x48] 置 0，使函数走快路径（不触发栈扩容 runtime entry）。
     * 与 E26 一致；补丁记录在 ctx.patches，透明可审计。
     */
    public void patchThrStackLimit() {
        long addr = ctx.manifest.thrBase + 0x48;
        byte[] old = ctx.faee.backend().mem_read(addr, 8);
        ctx.faee.backend().mem_write(addr, DartArgumentMarshaller.longBytes(0));
        ctx.patches.add(String.format("THR+0x48 @0x%x: 0x%s -> 0x0（栈阈值快路径）",
                addr, com.faee.unidbg.snapshot.SnapshotManifest.sha256(old).substring(0, 16)));
    }

    /** 执行 fn(value)。SMI_STACK_ARG_0 约定。 */
    public DartExecutionResult invoke(FunctionDescriptor fn, long value, long maxInsns) {
        validate(fn);
        Backend backend = ctx.faee.backend();
        List<String> externalCalls = new ArrayList<>();

        // 现场寄存器清场（避免跨调用残留）+ 事件 Hook 捕获外部访问
        ErrorCapture capture = new ErrorCapture(externalCalls);
        capture.attach(backend);

        DartArgumentMarshaller.marshalSmiStackArg0(backend, ctx.dartSp, value);
        for (int i = 0; i <= 30; i++) {
            if (i == 15) {
                continue;   // x15 = Dart SP 已设置
            }
            if (i == 26) {
                backend.reg_write(Arm64Const.UC_ARM64_REG_X26, ctx.manifest.thrBase);
                continue;
            }
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0 + i, 0xA000 + i);
        }
        backend.reg_write(Arm64Const.UC_ARM64_REG_X30, ctx.park);

        long entry = ctx.moduleBase + fn.entryVaddr;
        String error = null;
        try {
            backend.emu_start(entry, ctx.park, 0, maxInsns);
        } catch (BackendException e) {
            error = e.getMessage();
        } finally {
            capture.detach();
        }

        long pc = backend.reg_read(Arm64Const.UC_ARM64_REG_PC).longValue();
        long rawX0 = DartReturnValueReader.readX0(backend);
        boolean reachedPark = pc == ctx.park;
        long ret = DartReturnValueReader.decodeSmiReturn(backend);
        boolean ok = error == null && reachedPark && externalCalls.isEmpty()
                && DartCallingConvention.of(fn.callingConvention) == DartCallingConvention.SMI_STACK_ARG_0;
        return new DartExecutionResult(ok, ret, rawX0, reachedPark, capture.insns[0], error, externalCalls);
    }

    public DartExecutionResult invoke(FunctionDescriptor fn, long value) {
        return invoke(fn, value, DEFAULT_MAX_INSNS);
    }

    /** 异常与外部调用捕获（步骤 13 的“无法模拟的调用明确报错”）。 */
    private static final class ErrorCapture {
        private final List<String> externalCalls;
        private final long[] insns = {0};
        private com.github.unidbg.arm.backend.EventMemHook memHook;
        private com.github.unidbg.arm.backend.InterruptHook intHook;
        private final Backend backend;

        ErrorCapture(List<String> externalCalls) {
            this.backend = null;
            this.externalCalls = externalCalls;
        }

        ErrorCapture(List<String> externalCalls, Backend ignored) {
            this.externalCalls = externalCalls;
            this.backend = null;
        }

        void attach(Backend backend) {
            memHook = new com.github.unidbg.arm.backend.EventMemHook() {
                @Override
                public boolean hook(Backend b, long address, int size, long value,
                                    Object user, com.github.unidbg.arm.backend.EventMemHook.UnmappedType type) {
                    externalCalls.add(String.format("外部内存访问 unmapped addr=0x%x size=%d %s",
                            address, size, type));
                    return false;   // 不处理，明确报错
                }

                @Override
                public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) {
                }

                @Override
                public void detach() {
                }
            };
            // 监听读/写/取指三类未映射事件（位图）
            backend.hook_add_new(memHook,
                    unicorn.UnicornConst.UC_HOOK_MEM_READ_UNMAPPED
                            | unicorn.UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED
                            | unicorn.UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED, null);

            intHook = new com.github.unidbg.arm.backend.InterruptHook() {
                @Override
                public void hook(Backend b, int intno, int swi, Object user) {
                    externalCalls.add(String.format("SVC/中断 intno=%d swi=%d（runtime entry 未实现）", intno, swi));
                }

                @Override
                public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) {
                }

                @Override
                public void detach() {
                }
            };
            backend.hook_add_new(intHook, null);

            // 指令计数：用 BlockHook 粗计 + CodeHook 精计代价高，这里用 CodeHook 计数足够（函数体小）
            com.github.unidbg.arm.backend.CodeHook counter = new com.github.unidbg.arm.backend.CodeHook() {
                @Override
                public void onAttach(com.github.unidbg.arm.backend.UnHook unHook) {
                }

                @Override
                public void hook(Backend b, long address, int size, Object user) {
                    insns[0]++;
                }

                @Override
                public void detach() {
                }
            };
            backend.hook_add_new(counter, 1, Long.MAX_VALUE, null);
            this.memHook = memHook;
            this.intHook = intHook;
        }

        void detach() {
        }
    }
}
