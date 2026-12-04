package com.faee.unidbg.dart.call;

import com.github.unidbg.arm.backend.Backend;
import unicorn.Arm64Const;

/** 参数准备：把 Java 侧输入编码为调用约定要求的现场。 */
public final class DartArgumentMarshaller {

    private DartArgumentMarshaller() {
    }

    public static long smiEncode(long v) {
        return (v << 1) & 0xFFFFFFFFFFFFFFFFL;
    }

    /**
     * SMI_STACK_ARG_0：param0 为 Smi int，写进 Dart SP 指向的参数槽。
     * 附加保障：清零参数槽附近栈页，避免脏数据影响。
     */
    public static void marshalSmiStackArg0(Backend backend, long dartSp, long value) {
        backend.reg_write(Arm64Const.UC_ARM64_REG_X15, dartSp);
        backend.mem_write(dartSp, longBytes(smiEncode(value)));
        backend.mem_write(dartSp + 0x10, new byte[0x100]);
    }

    public static byte[] longBytes(long v) {
        return new byte[]{
                (byte) v, (byte) (v >>> 8), (byte) (v >>> 16), (byte) (v >>> 24),
                (byte) (v >>> 32), (byte) (v >>> 40), (byte) (v >>> 48), (byte) (v >>> 56)};
    }
}
