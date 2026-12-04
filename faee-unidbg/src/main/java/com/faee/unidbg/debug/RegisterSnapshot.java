package com.faee.unidbg.debug;

import com.github.unidbg.arm.backend.Backend;
import com.faee.unidbg.arm.Arm64Regs;

import java.util.LinkedHashMap;
import java.util.Map;

/** 某一时刻的 ARM64 寄存器现场（X0–X30、SP、PC、NZCV）。 */
public final class RegisterSnapshot {
    public final long[] x = new long[31];
    public final long sp;
    public final long pc;
    public final long nzcv;

    private RegisterSnapshot(Backend b) {
        for (int i = 0; i <= 30; i++) {
            x[i] = Arm64Regs.readX(b, i);
        }
        this.sp = Arm64Regs.readSp(b);
        this.pc = Arm64Regs.readPc(b);
        this.nzcv = Arm64Regs.readNzcv(b);
    }

    public static RegisterSnapshot capture(Backend b) {
        return new RegisterSnapshot(b);
    }

    /** 每行一个寄存器的十六进制 + 十进制视图；annotator 可为 null，用于给地址加注（所属区域/模块偏移）。 */
    public String format(java.util.function.Function<Long, String> annotator) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i <= 30; i++) {
            String label = "X" + i;
            if (i == 29) {
                label = "X29 (FP)";
            } else if (i == 30) {
                label = "X30 (LR)";
            }
            sb.append(String.format("%-9s 0x%016x  %-22d", label, x[i], x[i]));
            if (annotator != null && x[i] != 0) {
                sb.append(annotator.apply(x[i]));
            }
            sb.append('\n');
        }
        sb.append(String.format("%-9s 0x%016x  %d%n", "SP", sp, sp));
        sb.append(String.format("%-9s 0x%016x  %d", "PC", pc, pc));
        if (annotator != null) {
            sb.append(annotator.apply(pc));
        }
        sb.append('\n');
        sb.append(String.format("%-9s 0x%016x%n", "NZCV", nzcv));
        return sb.toString();
    }

    public Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i <= 30; i++) {
            m.put("x" + i, x[i]);
        }
        m.put("sp", sp);
        m.put("pc", pc);
        m.put("nzcv", nzcv);
        return m;
    }
}
