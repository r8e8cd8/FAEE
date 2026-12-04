package com.faee.unidbg.arm;

import com.github.unidbg.arm.backend.Backend;
import unicorn.Arm64Const;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * ARM64 寄存器访问与指令识别。
 *
 * 注意：unicorn 的寄存器 ID 并不连续——X0..X28 相连，但 X29=1、X30=2（FP/LR 的别名），
 * 绝不能用 UC_ARM64_REG_X0 + i 推算。这里按名字逐个取常量并在类加载时校验。
 */
public final class Arm64Regs {
    public static final int X29 = Arm64Const.UC_ARM64_REG_X29;
    public static final int X30 = Arm64Const.UC_ARM64_REG_X30;
    public static final int SP = Arm64Const.UC_ARM64_REG_SP;
    public static final int PC = Arm64Const.UC_ARM64_REG_PC;
    public static final int NZCV = Arm64Const.UC_ARM64_REG_NZCV;

    private static final int[] X = new int[31];

    static {
        try {
            for (int i = 0; i <= 30; i++) {
                X[i] = Arm64Const.class.getField("UC_ARM64_REG_X" + i).getInt(null);
            }
            if (X[29] != X29 || X[30] != X30) {
                throw new IllegalStateException("X29/X30 常量与 FP/LR 不一致");
            }
        } catch (ReflectiveOperationException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private Arm64Regs() {
    }

    /** X0..X30 的 unicorn 寄存器 ID。 */
    public static int x(int i) {
        return X[i];
    }

    public static long readX(Backend b, int i) {
        return b.reg_read(X[i]).longValue();
    }

    public static void writeX(Backend b, int i, long value) {
        b.reg_write(X[i], value);
    }

    public static long readPc(Backend b) {
        return b.reg_read(PC).longValue();
    }

    public static long readSp(Backend b) {
        return b.reg_read(SP).longValue();
    }

    public static long readNzcv(Backend b) {
        return b.reg_read(NZCV).longValue();
    }

    /** 读取 addr 处的 32 位指令字。 */
    public static int instructionAt(Backend b, long addr) {
        return ByteBuffer.wrap(b.mem_read(addr, 4)).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }

    public static boolean isBl(int insn) {
        return (insn >>> 26) == 0x25;
    }

    public static boolean isB(int insn) {
        return (insn >>> 26) == 0x05;
    }

    public static boolean isBlr(int insn) {
        return (insn & 0xFFFFFC1F) == 0xD63F0000;
    }

    public static boolean isRet(int insn) {
        return (insn & 0xFFFFFC1F) == 0xD65F03C0;
    }

    /** BLR 指令里被调用的寄存器编号。 */
    public static int blrReg(int insn) {
        return (insn >>> 5) & 0x1F;
    }

    /** BL / B 的目标地址（imm26 有符号，左移 2 位）。 */
    public static long branchTarget(long pc, int insn) {
        long imm = insn & 0x03FFFFFFL;
        if ((imm & 0x02000000L) != 0) {
            imm -= 0x04000000L;
        }
        return pc + (imm << 2);
    }

    public static long signExtend32(int v) {
        return (long) v;
    }
}
