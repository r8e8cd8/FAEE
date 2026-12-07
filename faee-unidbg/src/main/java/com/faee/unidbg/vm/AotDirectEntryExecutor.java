package com.faee.unidbg.vm;

import com.faee.unidbg.arm.Arm64Regs;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.UnHook;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 活 VM 内 AOT 机器码直接执行器（Q3' 能力的通用形式）。
 *
 * 不依赖 SnapshotMemoryMapper、真机 dump 或 Dart_* API  replay：
 * 在已初始化的 Unidbg VM 内，先用一次正常调用录制真实 AOT 指令区的
 * 入口 PC、ret PC 与完整寄存器现场（x0..x30 / sp / nzcv），再把现场写回，
 * 脱离 Dart API 直接 emu_start 同一段机器码。
 *
 * 关键工程点：emu_start 的 until 只在翻译块边界检查，会越过 ret 进入
 * Dart API 尾段；必须用指令级 CodeHook 在 AOT 自身 ret 之前 emu_stop()。
 *
 * 适用边界：单次进入 AOT 区的叶子函数；不做 JIT、不做深递归栈快照重建、
 * 不保证跨函数尾调用。执行结果由调用方按业务语义校验，本类只保证
 * 「同一现场、同一段机器码、无未映射访问、停在录制的 ret」。
 */
public final class AotDirectEntryExecutor {

    private AotDirectEntryExecutor() {
    }

    /** 需要被现场录制的动作（通常是一次正常的 Dart API 调用）。 */
    @FunctionalInterface
    public interface Action {
        void run() throws Exception;
    }

    /** 一次正常调用期间录制的 AOT 现场。 */
    public static final class CapturedFrame {
        /** x0..x30(0..30), sp(31), entryPc(32), nzcv(33)。 */
        public final long[] regs = new long[34];
        /** 第一条落在 AOT 指令区的 PC。 */
        public long entry;
        /** 最后一条落在 AOT 指令区的 PC（AOT 自身 ret 之前）。 */
        public long ret;
        /** 录制期间命中的 AOT 指令数。 */
        public long aotInsns;
        /** ret PC 处的 X0（原始返回值，未做业务语义解码）。 */
        public long retX0;

        public boolean valid() {
            return entry != 0 && ret != 0 && aotInsns > 0;
        }

        @Override
        public String toString() {
            return String.format("entry=0x%x ret=0x%x aotInsns=%d x0@entry=0x%x sp=0x%x",
                    entry, ret, aotInsns, regs[0], regs[31]);
        }
    }

    /**
     * 用限址 CodeHook 录制一次正常调用进入 AOT 指令区时的现场。
     * Hook 只读寄存器，不改写任何执行语义；action 结束后立即卸载。
     */
    public static CapturedFrame record(Backend backend, long codeStart, long codeEnd, Action action)
            throws Exception {
        CapturedFrame frame = new CapturedFrame();
        final boolean[] captured = {false};
        final UnHook[] holder = new UnHook[1];
        CodeHook trace = new CodeHook() {
            @Override
            public void onAttach(UnHook unHook) {
                holder[0] = unHook;
            }

            @Override
            public void hook(Backend b, long address, int size, Object user) {
                frame.aotInsns++;
                frame.ret = address;
                frame.retX0 = Arm64Regs.readX(b, 0);
                if (!captured[0]) {
                    captured[0] = true;
                    frame.entry = address;
                    for (int i = 0; i <= 30; i++) {
                        frame.regs[i] = Arm64Regs.readX(b, i);
                    }
                    frame.regs[31] = Arm64Regs.readSp(b);
                    frame.regs[32] = address;
                    frame.regs[33] = Arm64Regs.readNzcv(b);
                }
            }

            @Override
            public void detach() {
            }
        };
        backend.hook_add_new(trace, codeStart, codeEnd, null);
        try {
            action.run();
        } finally {
            if (holder[0] != null) {
                holder[0].unhook();
            }
        }
        return frame;
    }

    /** 一次直接回放的结果。 */
    public static final class ReplayResult {
        public final long endPc;
        public final long endX0;
        /** 是否命中录制的 AOT ret（由指令级 Hook 精确 emu_stop）。 */
        public final boolean stoppedAtRet;
        public final long insns;
        public final String error;
        public final List<String> faults;
        /** 最后若干条 PC，便于崩溃时定位越界点。 */
        public final List<String> tail;
        /** 开头若干条（含 x26/x28），用于对比回放最初走了哪里。 */
        public final List<String> head;

        ReplayResult(long endPc, long endX0, boolean stoppedAtRet, long insns, String error,
                     List<String> faults, List<String> tail, List<String> head) {
            this.endPc = endPc;
            this.endX0 = endX0;
            this.stoppedAtRet = stoppedAtRet;
            this.insns = insns;
            this.error = error;
            this.faults = Collections.unmodifiableList(faults);
            this.tail = Collections.unmodifiableList(tail);
            this.head = Collections.unmodifiableList(head);
        }

        public boolean ok() {
            return error == null && stoppedAtRet && faults.isEmpty();
        }

        @Override
        public String toString() {
            return String.format("endPc=0x%x endX0=0x%x stoppedAtRet=%b insns=%d error=%s faults=%s",
                    endPc, endX0, stoppedAtRet, insns, error, faults);
        }
    }

    /**
     * 只把录制现场写回后端，不执行任何指令。
     * 供外部调试器（FaeeDebugger）在同一 AOT 现场上下断点、单步、读寄存器。
     */
    public static void restore(Backend backend, CapturedFrame frame) {
        if (frame == null || !frame.valid()) {
            throw new IllegalArgumentException("无有效录制现场");
        }
        for (int i = 0; i <= 30; i++) {
            Arm64Regs.writeX(backend, i, frame.regs[i]);
        }
        backend.reg_write(Arm64Const.UC_ARM64_REG_SP, frame.regs[31]);
        backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, frame.regs[33]);
    }

    /**
     * 脱离 Dart API，把录制现场写回后直接执行同一段 AOT 机器码。
     * 全程不调用任何 Dart_* 函数；未映射访问只记录不修复，便于如实判定失败。
     */
    public static ReplayResult replay(Backend backend, CapturedFrame frame, long maxInsns) {
        if (frame == null || !frame.valid()) {
            return new ReplayResult(0, 0, false, 0, "无有效录制现场",
                    Collections.emptyList(), Collections.emptyList(), Collections.emptyList());
        }
        restore(backend, frame);

        final List<String> faults = new ArrayList<>();
        final List<String> tail = new ArrayList<>();
        final List<String> head = new ArrayList<>();
        final long[] insns = {0};
        final long[] stopSeen = {0};
        final UnHook[] tailHolder = new UnHook[1];
        final UnHook[] faultHolder = new UnHook[1];

        CodeHook stopHook = new CodeHook() {
            @Override
            public void onAttach(UnHook unHook) {
                tailHolder[0] = unHook;
            }

            @Override
            public void hook(Backend b, long address, int size, Object user) {
                insns[0]++;
                if (head.size() < 64) {
                    head.add(String.format("0x%x x26=0x%x x28=0x%x x21=0x%x sp=0x%x",
                            address, Arm64Regs.readX(b, 26), Arm64Regs.readX(b, 28),
                            Arm64Regs.readX(b, 21), Arm64Regs.readSp(b)));
                }
                if (tail.size() >= 32) {
                    tail.remove(0);
                }
                tail.add(String.format("0x%x x20=0x%x sp=0x%x",
                        address, Arm64Regs.readX(b, 20), Arm64Regs.readSp(b)));
                if (address == frame.ret) {
                    stopSeen[0]++;
                    b.emu_stop();
                }
            }

            @Override
            public void detach() {
            }
        };
        backend.hook_add_new(stopHook, 1, Long.MAX_VALUE, null);

        EventMemHook faultHook = new EventMemHook() {
            @Override
            public void onAttach(UnHook unHook) {
                faultHolder[0] = unHook;
            }

            @Override
            public boolean hook(Backend b, long address, int size, long value,
                                Object user, UnmappedType type) {
                faults.add(String.format("%s addr=0x%x size=%d value=0x%x pc=0x%x x0=0x%x x20=0x%x sp=0x%x",
                        type, address, size, value, Arm64Regs.readPc(b),
                        Arm64Regs.readX(b, 0), Arm64Regs.readX(b, 20), Arm64Regs.readSp(b)));
                return false;
            }

            @Override
            public void detach() {
            }
        };
        backend.hook_add_new(faultHook,
                UnicornConst.UC_HOOK_MEM_READ_UNMAPPED
                        | UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED
                        | UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED, null);

        String error = null;
        try {
            backend.emu_start(frame.entry, 0, 0, maxInsns);
        } catch (BackendException e) {
            error = e.getMessage();
        } catch (Throwable t) {
            error = t.getClass().getSimpleName() + ": " + t.getMessage();
        } finally {
            if (tailHolder[0] != null) {
                tailHolder[0].unhook();
            }
            if (faultHolder[0] != null) {
                faultHolder[0].unhook();
            }
        }

        long endPc = backend.reg_read(Arm64Const.UC_ARM64_REG_PC).longValue();
        long endX0 = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
        return new ReplayResult(endPc, endX0, stopSeen[0] > 0, insns[0], error, faults, tail, head);
    }
}
