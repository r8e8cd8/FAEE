package com.faee.unidbg.debug;

import com.faee.unidbg.arm.Arm64Regs;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.InterruptHook;
import com.github.unidbg.arm.backend.UnHook;
import unicorn.UnicornConst;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * 执行控制引擎（步骤 15/16/20）。Hook 只在 attach 时安装一次，之后所有执行共用同一条路径：
 * 断点（含条件断点）、单指令、步过函数、指定地址执行、最大指令数、超时、外部访问捕获、调用链追踪。
 *
 * 停下语义：在指令执行前停住，PC 指向尚未执行的那条指令；恢复时从 PC 继续，
 * 不会在同一条断点上重复停下。
 */
public final class FaeeDebugger {

    public enum State { IDLE, RUNNING, PAUSED, FINISHED, ERROR }

    public enum StopReason { BREAKPOINT, STEP, RUN_UNTIL, LIMIT, TIMEOUT, ERROR, FINISHED }

    /** 一次 run 的结果。 */
    public static final class RunOutcome {
        public final State state;
        public final StopReason reason;
        public final long pc;
        public final long instructions;
        public final String error;          // null = 无
        public final Breakpoint breakpoint; // BREAKPOINT 时非 null

        RunOutcome(State state, StopReason reason, long pc, long instructions,
                   String error, Breakpoint breakpoint) {
            this.state = state; this.reason = reason; this.pc = pc;
            this.instructions = instructions; this.error = error; this.breakpoint = breakpoint;
        }

        @Override
        public String toString() {
            return String.format("RunOutcome{%s/%s pc=0x%x insns=%d%s%s}", state, reason, pc, instructions,
                    breakpoint != null ? " bp=" + breakpoint.label : "",
                    error != null ? " err=" + error : "");
        }
    }

    private enum StepMode { NONE, INTO, OVER }
    private enum UntilKind { NONE, UNTIL, OVER }

    public static final long DEFAULT_MAX_INSNS = 100_000;
    public static final long DEFAULT_TIMEOUT_MS = 10_000;

    private final Backend backend;
    private final Function<Long, String> annotator;
    private final BreakpointManager breakpoints;

    private UnHook codeUnHook;
    private UnHook memUnHook;
    private UnHook intUnHook;

    private final List<String> externalEvents = new ArrayList<>();
    /** 补环境引擎：默认 OFF（如实失败）。 */
    private final EnvSupplement supplement = new EnvSupplement(EnvSupplement.Policy.OFF);
    private CallTracer tracer;

    private State state = State.IDLE;
    private long park = -1;
    private long maxInsns = DEFAULT_MAX_INSNS;
    private long timeoutMs = DEFAULT_TIMEOUT_MS;

    // 单次 run 内的控制状态
    private long insnCount;
    private long deadlineNanos;
    private StopReason pendingStop;
    private Breakpoint stopBreakpoint;
    private long stepOffAt = -1;          // 从该地址恢复时跳过断点检查（正是停在其上的断点）
    private StepMode stepMode = StepMode.NONE;
    private int stepRemaining;
    private long stepOverReturn;
    private UntilKind untilKind = UntilKind.NONE;
    private long untilAddr;

    public FaeeDebugger(Backend backend, BreakpointManager breakpoints,
                        Function<Long, String> annotator) {
        this.backend = backend;
        this.breakpoints = breakpoints;
        this.annotator = annotator;
    }

    // ------------------------------------------------------------ 生命周期

    /** 设置返回落点；允许在首次 run 之前配置，供 step/runUntil 直接使用。 */
    public synchronized FaeeDebugger park(long park) {
        if (state == State.RUNNING) {
            throw new IllegalStateException("执行中不能修改落点");
        }
        this.park = park;
        return this;
    }

    /** 安装 Hook（幂等）。 */
    public synchronized void attach() {
        if (codeUnHook != null) {
            return;
        }
        CodeHook code = new CodeHook() {
            @Override
            public void onAttach(UnHook unHook) {
                codeUnHook = unHook;
            }

            @Override
            public void hook(Backend b, long address, int size, Object user) {
                onInstruction(address);
            }

            @Override
            public void detach() {
            }
        };
        backend.hook_add_new(code, 1, Long.MAX_VALUE, null);

        EventMemHook mem = new EventMemHook() {
            @Override
            public boolean hook(Backend b, long address, int size, long value,
                                Object user, EventMemHook.UnmappedType type) {
                // 补环境优先：策略允许且成功补页 → 执行继续，补页记录进 supplement 与 externalEvents。
                // 不允许 → 如实失败（铁律：不提供无痕空补）。
                if (supplement.handle(b, address, size, type, Arm64Regs.readPc(b))) {
                    externalEvents.add(String.format("supplemented %s addr=0x%x size=%d pc=0x%x",
                            type, address, size, Arm64Regs.readPc(b)));
                    return true;
                }
                externalEvents.add(String.format("unmapped %s addr=0x%x size=%d pc=0x%x",
                        type, address, size, Arm64Regs.readPc(b)));
                return false;
            }

            @Override
            public void onAttach(UnHook unHook) {
                memUnHook = unHook;
            }

            @Override
            public void detach() {
            }
        };
        backend.hook_add_new(mem, UnicornConst.UC_HOOK_MEM_READ_UNMAPPED
                | UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED
                | UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED, null);

        InterruptHook intr = new InterruptHook() {
            @Override
            public void hook(Backend b, int intno, int swi, Object user) {
                externalEvents.add(String.format("interrupt intno=%d swi=%d pc=0x%x（runtime entry 未实现）",
                        intno, swi, Arm64Regs.readPc(b)));
            }

            @Override
            public void onAttach(UnHook unHook) {
                intUnHook = unHook;
            }

            @Override
            public void detach() {
            }
        };
        backend.hook_add_new(intr, null);
    }

    public synchronized void detach() {
        if (codeUnHook != null) {
            codeUnHook.unhook();
            codeUnHook = null;
        }
        if (memUnHook != null) {
            memUnHook.unhook();
            memUnHook = null;
        }
        if (intUnHook != null) {
            intUnHook.unhook();
            intUnHook = null;
        }
    }

    // ------------------------------------------------------------ 执行控制

    /** 从 pc 执行到 park（返回落点），受最大指令数与超时保护。 */
    public synchronized RunOutcome run(long pc, long park, long maxInsns, long timeoutMs) {
        if (state == State.RUNNING) {
            throw new IllegalStateException("已在执行中");
        }
        this.park = park;
        this.maxInsns = maxInsns;
        this.timeoutMs = timeoutMs;
        insnCount = 0;
        deadlineNanos = System.nanoTime() + timeoutMs * 1_000_000L;
        pendingStop = null;
        stopBreakpoint = null;
        externalEvents.clear();
        supplement.clear();
        // 注意：不能在这里清 stepMode/untilKind —— stepInto/stepOver/runUntil 是先设置控制状态、
        // 再调用 run() 的；在这里清零会把调用方的意图抹掉，导致它们永远跑到底。
        // 统一在 run() 返回前清理（见方法末尾）。
        // 只有"从某条指令恢复、而该指令上正好有断点"时才跨过它（step/resume 场景）。
        // 全新从入口起跑（stepInto / runUntil / resume 之外的 run）必须让入口断点命中。
        // 用 state 区分：RUNNING 不可能走到这里；PAUSED 表示从断点现场恢复；其余为全新开始。
        boolean resuming = (state == State.PAUSED);
        stepOffAt = (resuming && breakpoints.enabledAt(pc) != null) ? pc : -1;

        state = State.RUNNING;
        String error = null;
        try {
            // count 传 0：指令数上限由 onInstruction 精确执行，不依赖后端的计数语义
            backend.emu_start(pc, park, timeoutMs > 0 ? timeoutMs * 1000 : 0, 0);
        } catch (BackendException e) {
            error = e.getMessage();
        }
        long now = Arm64Regs.readPc(backend);

        RunOutcome out;
        if (pendingStop != null) {
            state = State.PAUSED;
            out = new RunOutcome(state, pendingStop, now, insnCount, null, stopBreakpoint);
        } else if (error != null) {
            state = State.ERROR;
            out = new RunOutcome(state, StopReason.ERROR, now, insnCount, error, null);
        } else if (now == park) {
            state = State.FINISHED;
            out = new RunOutcome(state, StopReason.FINISHED, now, insnCount, null, null);
        } else {
            // 后端自行停止但既非落点也非我方请求：按上限处理，绝不当作成功
            state = State.PAUSED;
            out = new RunOutcome(state, StopReason.LIMIT, now, insnCount,
                    "后端在非落点地址停止 pc=0x" + Long.toHexString(now), null);
        }
        pendingStop = null;
        stopBreakpoint = null;
        stepMode = StepMode.NONE;
        untilKind = UntilKind.NONE;
        stepOffAt = -1;
        return out;
    }

    public RunOutcome run(long pc, long park) {
        return run(pc, park, maxInsns, timeoutMs);
    }

    /** 从当前 PC 继续执行到 park。 */
    public RunOutcome resume() {
        requireParked();
        return run(Arm64Regs.readPc(backend), park);
    }

    /** 单指令执行（进入函数调用）。 */
    public RunOutcome stepInto() {
        requireParked();
        stepMode = StepMode.INTO;
        stepRemaining = 1;
        return run(Arm64Regs.readPc(backend), park);
    }

    /** 单步跳过函数调用：若当前指令是 BL/BLR，则执行到其返回地址，中途不在被调函数内停下。 */
    public RunOutcome stepOver() {
        requireParked();
        long pc = Arm64Regs.readPc(backend);
        int insn = Arm64Regs.instructionAt(backend, pc);
        if (Arm64Regs.isBl(insn)) {
            stepOverReturn = pc + 4;
            stepMode = StepMode.OVER;
        } else if (Arm64Regs.isBlr(insn)) {
            stepOverReturn = Arm64Regs.readX(backend, 30);
            stepMode = StepMode.OVER;
        } else {
            stepMode = StepMode.INTO;
        }
        stepRemaining = 1;
        return run(pc, park);
    }

    /** 执行到指定地址（期间断点仍然有效）。 */
    public RunOutcome runUntil(long addr) {
        requireParked();
        long pc = Arm64Regs.readPc(backend);
        if (pc == addr) {
            throw new IllegalStateException("已在目标地址 0x" + Long.toHexString(addr)
                    + "，如需越过请用 stepInto");
        }
        untilKind = UntilKind.UNTIL;
        untilAddr = addr;
        return run(pc, park);
    }

    /** 执行到当前函数返回（以当前 LR 为返回地址）；LR 已是落点则相当于 resume。 */
    public RunOutcome runUntilReturn() {
        requireParked();
        long lr = Arm64Regs.readX(backend, 30);
        return lr == park ? resume() : runUntil(lr);
    }

    /** 请求在当前指令前暂停（协作式：由执行线程在下一条指令处响应）。 */
    public synchronized void pause() {
        if (state == State.RUNNING && pendingStop == null) {
            pendingStop = StopReason.LIMIT;
            stopBreakpoint = null;
            backend.emu_stop();
        }
    }

    private void requireParked() {
        if (state == State.RUNNING) {
            throw new IllegalStateException("执行中，不能下控制命令");
        }
        if (park < 0) {
            throw new IllegalStateException("尚未设置落点：先调用 run(pc, park, …)");
        }
    }

    // ------------------------------------------------------------ 每条指令

    private void onInstruction(long address) {
        if (state != State.RUNNING) {
            return;
        }
        if (address == park) {
            return;   // 到达落点，指令不执行
        }
        insnCount++;
        if (insnCount > maxInsns) {
            requestStop(StopReason.LIMIT, null);
            return;
        }
        if ((insnCount & 0xFF) == 0 && System.nanoTime() > deadlineNanos) {
            requestStop(StopReason.TIMEOUT, null);
            return;
        }

        boolean stepping = stepMode != StepMode.NONE;
        if (stepping) {
            if (stepRemaining > 0) {
                // 这就是被“单步”的那条指令：放行执行
                stepRemaining--;
            } else if (stepMode == StepMode.INTO) {
                stepMode = StepMode.NONE;
                requestStop(StopReason.STEP, null);
                return;
            } else if (address == stepOverReturn) {
                stepMode = StepMode.NONE;
                requestStop(StopReason.STEP, null);
                return;
            } else {
                // 落进了被调函数：自动执行到返回地址，期间不被断点打断
                stepMode = StepMode.NONE;
                untilKind = UntilKind.OVER;
                untilAddr = stepOverReturn;
            }
        }

        if (!stepping && address != stepOffAt) {
            if (untilKind != UntilKind.NONE && address == untilAddr) {
                requestStop(untilKind == UntilKind.OVER ? StopReason.STEP : StopReason.RUN_UNTIL, null);
                return;
            }
            Breakpoint bp = breakpoints.enabledAt(address);
            if (bp != null) {
                RegisterSnapshot snap = RegisterSnapshot.capture(backend);
                if (bp.condition == null || bp.condition.test(snap)) {
                    bp.hitCount++;
                    bp.lastSnapshot = snap;
                    requestStop(StopReason.BREAKPOINT, bp);
                    return;
                }
            }
        }
        if (address == stepOffAt) {
            stepOffAt = -1;
        }

        if (tracer != null) {
            tracer.onInsn(address);
        }
    }

    private void requestStop(StopReason reason, Breakpoint bp) {
        if (pendingStop == null) {
            pendingStop = reason;
            stopBreakpoint = bp;
        }
        backend.emu_stop();
    }

    // ------------------------------------------------------------ 查看与状态

    public State state() {
        return state;
    }

    public long pc() {
        return Arm64Regs.readPc(backend);
    }

    public RegisterSnapshot registers() {
        return RegisterSnapshot.capture(backend);
    }

    public String formatRegisters() {
        return registers().format(annotator);
    }

    public BreakpointManager breakpoints() {
        return breakpoints;
    }

    /** 本次 run 期间捕获的外部事件（未映射访问、中断）。空列表 = 没有触达任何未实现的依赖。 */
    public synchronized List<String> externalEvents() {
        return new ArrayList<>(externalEvents);
    }

    /** 补环境引擎（默认 OFF）。 */
    public EnvSupplement supplement() {
        return supplement;
    }

    /** 本次 run 的补页清单是否为空（空 = 无补环境介入，结果 clean）。 */
    public synchronized boolean supplementClean() {
        return supplement.isEmpty();
    }

    public FaeeDebugger tracer(CallTracer tracer) {
        this.tracer = tracer;
        return this;
    }

    public CallTracer tracer() {
        return tracer;
    }

    public String describe(long addr) {
        return annotator == null ? "" : annotator.apply(addr);
    }

    /** 把 LR 指向的地址换算成“函数内偏移”用：返回模块基址无关的描述。 */
    public Backend backend() {
        return backend;
    }
}
