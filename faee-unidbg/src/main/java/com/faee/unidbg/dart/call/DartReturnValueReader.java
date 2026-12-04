package com.faee.unidbg.dart.call;

import com.github.unidbg.arm.backend.Backend;
import unicorn.Arm64Const;

/** 返回值读取：Smi 解码（算术右移 1 位，64 位有符号）。 */
public final class DartReturnValueReader {

    private DartReturnValueReader() {
    }

    public static long readX0(Backend backend) {
        return backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
    }

    public static long smiDecode(long x) {
        return x >> 1;   // Java long 算术右移
    }

    /** SMI_STACK_ARG_0 约定下的返回值解码。 */
    public static long decodeSmiReturn(Backend backend) {
        return smiDecode(readX0(backend));
    }
}
