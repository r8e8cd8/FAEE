package com.faee.unidbg.emulator;

import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.file.linux.AndroidFileIO;

/**
 * U11 关卡 A 用的 Android64 模拟器：把 syscall handler 换成支持 64 位 mmap 的变体。
 *
 * 与标准 AndroidARM64Emulator 的唯一差别是 createSyscallHandler 返回
 * LargeMmapSyscallHandler；其他行为（内存加载器、Dalvik VM、backend 工厂）全部沿用父类。
 * rootDir 传 null、backendFactories 传 null 与 AndroidEmulatorBuilder.build() 的默认值一致。
 */
public final class FaeeAndroid64Emulator extends AndroidARM64Emulator {

    private LargeMmapSyscallHandler handler;

    public FaeeAndroid64Emulator(String processName) {
        super(processName, null, null);
    }

    @Override
    protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
        handler = new LargeMmapSyscallHandler(svcMemory);
        return handler;
    }

    /** 返回可能在 Dart_Initialize 期间拦截到的超大 mmap 记录（未发生则为 null）。 */
    public LargeMmapSyscallHandler largeMmapHandler() {
        return handler;
    }
}
