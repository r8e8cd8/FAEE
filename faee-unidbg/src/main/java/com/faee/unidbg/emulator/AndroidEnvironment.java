package com.faee.unidbg.emulator;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;

import java.io.File;

/**
 * FAEE 的 Android 运行环境配置。
 * U1 阶段只配置基础环境（libc resolver / 通用栈）；U2 加载 Flutter SO 时再扩展 DalvikVM。
 */
public class AndroidEnvironment {

    private final AndroidEmulator emulator;
    private Memory memory;

    public AndroidEnvironment(AndroidEmulator emulator) {
        this.emulator = emulator;
    }

    /** 初始化内存与 libc resolver（API level 23）。 */
    public void init() {
        this.memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(23));
    }

    /** 为手工执行的裸机码准备栈空间（返回栈底高地址）。U1 裸机执行使用。 */
    public long setupStack(long size) {
        com.github.unidbg.pointer.UnidbgPointer stack = memory.mmap(
                (int) size,
                unicorn.UnicornConst.UC_PROT_READ | unicorn.UnicornConst.UC_PROT_WRITE);
        return stack.peer;
    }

    /** U2 预留：创建 DalvikVM 并加载 SO。 */
    public com.github.unidbg.Module loadSo(File soFile, boolean forceCallInit) {
        com.github.unidbg.linux.android.dvm.VM vm = emulator.createDalvikVM((File) null);
        return vm.loadLibrary(soFile, forceCallInit).getModule();
    }
}
