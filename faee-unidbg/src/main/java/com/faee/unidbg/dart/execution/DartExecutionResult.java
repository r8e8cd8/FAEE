package com.faee.unidbg.dart.execution;

/** 统一执行结果：返回值、到达情况、外部调用记录、异常。 */
public final class DartExecutionResult {
    public final boolean ok;
    public final long returnValue;       // 约定解码后的返回值（如 Smi 已 >>1）
    public final long rawX0;
    public final boolean reachedPark;    // ret 后落到停靠页
    public final long executedInstructions;
    public final String error;           // 执行异常（null = 无）
    public final java.util.List<String> externalCalls;   // 捕获的未解析外部调用

    DartExecutionResult(boolean ok, long returnValue, long rawX0, boolean reachedPark,
                        long executedInstructions, String error, java.util.List<String> externalCalls) {
        this.ok = ok;
        this.returnValue = returnValue;
        this.rawX0 = rawX0;
        this.reachedPark = reachedPark;
        this.executedInstructions = executedInstructions;
        this.error = error;
        this.externalCalls = externalCalls;
    }

    @Override
    public String toString() {
        return String.format("DartExecutionResult{ok=%s ret=%d rawX0=0x%x park=%s insns=%d ext=%d err=%s}",
                ok, returnValue, rawX0, reachedPark, executedInstructions,
                externalCalls.size(), error);
    }
}
