package com.faee.unidbg.debug;

import com.faee.unidbg.arm.Arm64Regs;
import com.github.unidbg.arm.backend.Backend;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 调用链追踪（步骤 20）：识别 BL / BLR 调用与函数返回，记录调用目标、调用前寄存器、
 * 返回地址、返回值与调用层级。由 FaeeDebugger 在每条指令前驱动。
 */
public final class CallTracer {

    /** 把地址翻译成人读名字（函数名/模块偏移）；由调用方提供。 */
    public interface Symbolizer {
        String symbol(long addr);
    }

    /** 一条调用链记录。kind: "bl" | "blr" | "ret"。 */
    public static final class CallRecord {
        public final int seq;
        public final String kind;
        public final long pc;
        public final long target;     // 调用目标；ret 记录为 -1
        public final long retAddr;    // 调用约定的返回地址；ret 记录为 -1
        public final int depth;
        public final long[] args = new long[8];   // 调用前 x0..x7
        public final long x15;
        public final long result;     // ret 记录：返回时的 x0；其他为 0

        CallRecord(int seq, String kind, long pc, long target, long retAddr, int depth,
                   Backend b, boolean isRet) {
            this.seq = seq;
            this.kind = kind;
            this.pc = pc;
            this.target = target;
            this.retAddr = retAddr;
            this.depth = depth;
            for (int i = 0; i < 8; i++) {
                args[i] = isRet ? 0 : Arm64Regs.readX(b, i);
            }
            this.x15 = isRet ? 0 : Arm64Regs.readX(b, 15);
            this.result = isRet ? Arm64Regs.readX(b, 0) : 0;
        }

        public Map<String, Object> toMap(Symbolizer sym) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("seq", seq);
            m.put("kind", kind);
            m.put("pc", String.format("0x%x", pc));
            if (sym != null) {
                m.put("pc_name", sym.symbol(pc));
            }
            if (!kind.equals("ret")) {
                m.put("target", String.format("0x%x", target));
                if (sym != null) {
                    m.put("target_name", sym.symbol(target));
                }
                List<Object> a = new ArrayList<>();
                for (long v : args) {
                    a.add(v);
                }
                m.put("args_x0_x7", a);
                m.put("x15", x15);
                m.put("ret_addr", String.format("0x%x", retAddr));
            } else {
                m.put("result_x0", result);
            }
            m.put("depth", depth);
            return m;
        }
    }

    private final Backend backend;
    private Symbolizer symbolizer;
    private int maxRecords = 10_000;
    /** 只记录 pc 落在该区间的调用/返回；默认全记。 */
    private long pcMin = Long.MIN_VALUE;
    private long pcMax = Long.MAX_VALUE;

    private final List<CallRecord> records = new ArrayList<>();
    private final Deque<Long> pendingReturns = new ArrayDeque<>();
    private int depth;

    public CallTracer(Backend backend) {
        this.backend = backend;
    }

    public CallTracer symbolizer(Symbolizer s) {
        this.symbolizer = s;
        return this;
    }

    public CallTracer maxRecords(int n) {
        this.maxRecords = n;
        return this;
    }

    /** 按地址筛选：只记录 pc ∈ [min, max] 的调用与返回。 */
    public CallTracer filterPc(long min, long max) {
        this.pcMin = min;
        this.pcMax = max;
        return this;
    }

    public void reset() {
        records.clear();
        pendingReturns.clear();
        depth = 0;
    }

    public List<CallRecord> records() {
        return records;
    }

    public int depth() {
        return depth;
    }

    private boolean inFilter(long pc) {
        return pc >= pcMin && pc <= pcMax;
    }

    /** 每条指令执行前调用（address 尚未执行）。 */
    public void onInsn(long address) {
        // 回到返回地址 = 被调函数已返回。栈的维护不受筛选影响。
        if (!pendingReturns.isEmpty() && pendingReturns.peek() == address) {
            pendingReturns.pop();
            if (depth > 0) {
                depth--;
            }
            if (inFilter(address)) {
                add(new CallRecord(records.size(), "ret", address, -1, -1, depth, backend, true));
            }
        }
        int insn = Arm64Regs.instructionAt(backend, address);
        if (Arm64Regs.isBl(insn)) {
            long target = Arm64Regs.branchTarget(address, insn);
            if (inFilter(address)) {
                add(new CallRecord(records.size(), "bl", address, target, address + 4, depth, backend, false));
            }
            pendingReturns.push(address + 4);
            depth++;
        } else if (Arm64Regs.isBlr(insn)) {
            int reg = Arm64Regs.blrReg(insn);
            long target = Arm64Regs.readX(backend, reg);
            long ret = Arm64Regs.readX(backend, 30);
            if (inFilter(address)) {
                add(new CallRecord(records.size(), "blr", address, target, ret, depth, backend, false));
            }
            pendingReturns.push(ret);
            depth++;
        }
    }

    private void add(CallRecord r) {
        if (records.size() < maxRecords) {
            records.add(r);
        }
    }

    /** 调用树文本：按层级缩进，→ 调用，← 返回。 */
    public String treeText() {
        StringBuilder sb = new StringBuilder();
        for (CallRecord r : records) {
            for (int i = 0; i < r.depth; i++) {
                sb.append("  ");
            }
            if (r.kind.equals("ret")) {
                sb.append(String.format("← 0x%x %s  x0=%d%n", r.pc, name(r.pc), r.result));
            } else {
                sb.append(String.format("→ 0x%x %s 0x%x %s  (x0=%d x1=%d x15=0x%x)%n",
                        r.pc, r.kind, r.target, name(r.target), r.args[0], r.args[1], r.x15));
            }
        }
        return sb.toString();
    }

    /** 每行一条记录的 JSON 导出。 */
    public String toJsonLines() {
        StringBuilder sb = new StringBuilder();
        for (CallRecord r : records) {
            sb.append(com.faee.unidbg.json.Json.write(r.toMap(symbolizer)));
        }
        return sb.toString();
    }

    private String name(long addr) {
        if (symbolizer == null) {
            return "";
        }
        String s = symbolizer.symbol(addr);
        return s == null || s.isEmpty() ? "" : "<" + s + ">";
    }
}
