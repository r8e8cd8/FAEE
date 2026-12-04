package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import unicorn.Arm64Const;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * U1 Task 4/5 验收测试：
 * 1. 真实 ARM64 机器码执行并校验结果
 * 2. 执行后寄存器读取
 * 3. 指令 Trace
 * 4. 断点命中
 * 5. 非法地址异常
 */
public class Arm64ExecutionTest {

    private FaeeEmulator faee;
    private Backend backend;
    private long codeAddr;
    private long stackAddr;

    @Before
    public void setUp() {
        faee = new FaeeEmulator("com.faee.unidbg.test");
        faee.raw().getMemory().setLibraryResolver(new com.github.unidbg.linux.android.AndroidResolver(23));
        backend = faee.backend();

        // 代码页：64KB RWX
        UnidbgPointer code = faee.memory().mmap(0x10000, unicorn.UnicornConst.UC_PROT_ALL);
        codeAddr = code.peer;
        // 栈：1MB RW
        UnidbgPointer stack = faee.memory().mmap(0x100000,
                unicorn.UnicornConst.UC_PROT_READ | unicorn.UnicornConst.UC_PROT_WRITE);
        stackAddr = stack.peer + 0x100000;
        RET_ADDR = codeAddr + 0xF000;
    }

    @After
    public void tearDown() throws Exception {
        faee.close();
    }

    private static int movz(int rd, int imm16) {
        return 0xD2800000 | (imm16 << 5) | rd;
    }

    private static int addX(int rd, int rn, int rm) {
        return 0x8B000000 | (rm << 16) | (rn << 5) | rd;
    }

    private static final int RET = 0xD65F03C0;
    /** LR 指向的“返回地址”，位于代码页尾部（已映射、无指令） */
    private long RET_ADDR;

    private void writeCode(int[] insns) {
        byte[] buf = new byte[insns.length * 4];
        for (int i = 0; i < insns.length; i++) {
            buf[i * 4] = (byte) insns[i];
            buf[i * 4 + 1] = (byte) (insns[i] >>> 8);
            buf[i * 4 + 2] = (byte) (insns[i] >>> 16);
            buf[i * 4 + 3] = (byte) (insns[i] >>> 24);
        }
        backend.mem_write(codeAddr, buf);
    }

    private void setReg(int reg, long v) {
        backend.reg_write(reg, v);
    }

    private long getReg(int reg) {
        return backend.reg_read(reg).longValue();
    }

    /** Task 4：movz + add + ret，期望 X0 = 100 + 23 = 123 */
    @Test
    public void testRealArm64Execution() {
        writeCode(new int[]{
                movz(0, 100),        // x0 = 100
                movz(1, 23),         // x1 = 23
                addX(0, 0, 1),       // x0 += x1
                RET
        });
        setReg(Arm64Const.UC_ARM64_REG_SP, stackAddr);
        setReg(Arm64Const.UC_ARM64_REG_X30, RET_ADDR);
        backend.emu_start(codeAddr, RET_ADDR, 5_000_000L, 0);
        assertEquals(123L, getReg(Arm64Const.UC_ARM64_REG_X0));
    }

    /** Task 4：非法地址必须抛异常 */
    @Test
    public void testInvalidAddressRaisesException() {
        writeCode(new int[]{RET});
        setReg(Arm64Const.UC_ARM64_REG_SP, stackAddr);
        long badAddr = 0x1000_0000_0000L;
        try {
            backend.emu_start(badAddr, badAddr + 4, 1_000_000L, 0);
            fail("expected BackendException for unmapped PC");
        } catch (BackendException expected) {
            // 通过
        }
    }

    /** Task 5：指令 Trace —— CodeHook 记录每条指令地址 */
    @Test
    public void testInstructionTrace() {
        writeCode(new int[]{
                movz(0, 1),
                movz(1, 2),
                addX(0, 0, 1),
                RET
        });
        List<Long> traced = new ArrayList<>();
        backend.hook_add_new(new CodeHook() {
            @Override
            public void onAttach(UnHook unHook) {
            }

            @Override
            public void hook(Backend b, long address, int size, Object user) {
                traced.add(address);
            }

            @Override
            public void detach() {
            }
        }, codeAddr, codeAddr + 0x10000, null);

        setReg(Arm64Const.UC_ARM64_REG_SP, stackAddr);
        setReg(Arm64Const.UC_ARM64_REG_X30, RET_ADDR);
        backend.emu_start(codeAddr, RET_ADDR, 5_000_000L, 0);

        assertEquals(4, traced.size());
        assertEquals(codeAddr, traced.get(0).longValue());
        assertEquals(3L, getReg(Arm64Const.UC_ARM64_REG_X0));
    }

    /** Task 5：断点命中并在回调后继续执行 */
    @Test
    public void testBreakpointHitAndContinue() {
        writeCode(new int[]{
                movz(0, 10),   // +0
                movz(1, 20),   // +4  <- 断点
                addX(0, 0, 1), // +8
                RET
        });
        boolean[] hit = {false};

        com.github.unidbg.debugger.Debugger dbg = faee.raw().attach();
        long bpAddr = codeAddr + 4;
        dbg.addBreakPoint(bpAddr, (emulator, address) -> {
            hit[0] = true;
            // 断点处读寄存器：x0 应已 = 10
            assertEquals(10L, backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue());
            return true; // true = 继续
        });

        setReg(Arm64Const.UC_ARM64_REG_SP, stackAddr);
        setReg(Arm64Const.UC_ARM64_REG_X30, RET_ADDR);
        backend.emu_start(codeAddr, RET_ADDR, 5_000_000L, 0);

        assertTrue("breakpoint must be hit", hit[0]);
        assertEquals(30L, getReg(Arm64Const.UC_ARM64_REG_X0));
    }

    /** Task 4/5：执行后寄存器全面读取（含 SP/PC/NZCV） */
    @Test
    public void testRegisterReadbackAfterExecution() {
        writeCode(new int[]{movz(2, 0x1234), RET});
        setReg(Arm64Const.UC_ARM64_REG_SP, stackAddr);
        setReg(Arm64Const.UC_ARM64_REG_X30, RET_ADDR);
        backend.emu_start(codeAddr, RET_ADDR, 5_000_000L, 0);

        assertEquals(0x1234L, getReg(Arm64Const.UC_ARM64_REG_X2));
        assertEquals(RET_ADDR, getReg(Arm64Const.UC_ARM64_REG_PC));
        assertEquals(stackAddr, getReg(Arm64Const.UC_ARM64_REG_SP));
        getReg(Arm64Const.UC_ARM64_REG_NZCV); // NZCV 可读即可
    }
}
