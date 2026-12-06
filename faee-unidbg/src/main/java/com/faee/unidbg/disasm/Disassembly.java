package com.faee.unidbg.disasm;

import com.faee.unidbg.arm.Arm64Regs;
import com.faee.unidbg.dart.function.FunctionDescriptor;
import com.github.unidbg.Emulator;
import capstone.api.Instruction;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

/**
 * 反汇编视图（步骤 21）：用 Unidbg 自带的 Capstone 反汇编模拟内存里的真实代码。
 * 函数边界、函数名来自外部静态工具（IDA 等）导出的函数表；这里不自己做函数发现。
 */
public final class Disassembly {

    /** 一条指令。 */
    public static final class Insn {
        public final long addr;
        public final int size;
        public final byte[] bytes;
        public final String mnemonic;
        public final String opStr;
        public final int word;
        /** 直接分支/调用（b / bl）的目标地址；其他为 -1。 */
        public final long target;

        Insn(long addr, int size, byte[] bytes, String mnemonic, String opStr) {
            this.addr = addr;
            this.size = size;
            this.bytes = bytes;
            this.mnemonic = mnemonic;
            this.opStr = opStr;
            this.word = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt();
            this.target = Arm64Regs.isBl(this.word) || Arm64Regs.isB(this.word)
                    ? Arm64Regs.branchTarget(addr, this.word) : -1;
        }

        public boolean isCall() {
            return Arm64Regs.isBl(word) || Arm64Regs.isBlr(word);
        }

        public boolean isReturn() {
            return Arm64Regs.isRet(word);
        }

        public boolean isBranch() {
            return Arm64Regs.isB(word);
        }
    }

    private final Emulator<?> emulator;

    public Disassembly(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    /** 从 startAddr 起线性反汇编，最多 maxCount 条。 */
    public List<Insn> range(long startAddr, int maxCount) {
        Instruction[] insns = emulator.disassemble(startAddr, maxCount * 4, maxCount);
        List<Insn> out = new ArrayList<>();
        if (insns == null) {
            return out;
        }
        for (Instruction i : insns) {
            out.add(new Insn(i.getAddress(), i.getSize(), i.getBytes(), i.getMnemonic(), i.getOpStr()));
        }
        return out;
    }

    /**
     * 反汇编一个函数：已知边界则反汇编 [entry, end)，否则取前 maxCount 条。
     * 反汇编的是模拟内存里的真实字节，而不是外部工具结果里的文本——保证调试时看到的和实际执行的一致。
     */
    public List<Insn> function(FunctionDescriptor fn, long moduleBase, int maxCount) {
        long entry = moduleBase + fn.entryVaddr;
        int count = maxCount;
        if (fn.endVaddr > fn.entryVaddr) {
            count = (int) Math.min(maxCount, (fn.endVaddr - fn.entryVaddr) / 4);
        }
        return range(entry, count);
    }

    /** 选中指令的地址 → 所在函数名（入口命中）。 */
    public static String nameOf(FunctionDescriptor fn, long insnAddr, long moduleBase) {
        return insnAddr == moduleBase + fn.entryVaddr ? fn.name : "";
    }

    /**
     * 文本视图：
     *   libapp.so+0x3d66c8  fd7bbfa9   stp x29, x30, [x15, #-0x10]!
     * 断点所在行以 " *" 标出；函数入口标注函数名。
     */
    public static String format(List<Insn> insns, long moduleBase, Set<Long> breakpoints,
                                Function<Long, String> symbolizer, Function<Long, String> annotator) {
        StringBuilder sb = new StringBuilder();
        for (Insn i : insns) {
            sb.append(breakpoints != null && breakpoints.contains(i.addr) ? " * " : "   ");
            sb.append(String.format("libapp.so+0x%-8x  ", i.addr - moduleBase));
            for (byte b : i.bytes) {
                sb.append(String.format("%02x", b));
            }
            sb.append(String.format("   %-8s %s", i.mnemonic, i.opStr));
            String suffix = "";
            if (symbolizer != null) {
                String name = i.target >= 0 ? symbolizer.apply(i.target) : symbolizer.apply(i.addr);
                if (name != null && !name.isEmpty()) {
                    suffix += "  ; <" + name + ">";
                }
            }
            if (annotator != null) {
                suffix += annotator.apply(i.target >= 0 ? i.target : i.addr);
            }
            sb.append(suffix).append('\n');
        }
        return sb.toString();
    }

    /** 函数内的直接调用目标（去重），用于建立调用关系。 */
    public static List<Long> callTargets(List<Insn> insns) {
        List<Long> out = new ArrayList<>();
        for (Insn i : insns) {
            if (Arm64Regs.isBl(i.word) && !out.contains(i.target)) {
                out.add(i.target);
            }
        }
        return out;
    }
}
