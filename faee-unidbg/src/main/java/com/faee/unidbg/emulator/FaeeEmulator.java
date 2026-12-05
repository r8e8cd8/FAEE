package com.faee.unidbg.emulator;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.memory.Memory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * FAEE 的 Unidbg ARM64 模拟器封装。
 * 职责：创建/关闭 AndroidEmulator，暴露 Backend 与 Memory。
 */
public class FaeeEmulator implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(FaeeEmulator.class);

    private final AndroidEmulator emulator;
    private final Memory memory;
    private final Backend backend;

    private final FaeeAndroid64Emulator largeMmapEmulator;

    public FaeeEmulator(String processName) {
        this(processName, false);
    }

    /**
     * @param supportLargeMmap true 时用自定义 syscall handler 拦截 Dart 的 8GB 堆保留 mmap
     *                         （Backend.mem_map 原生 64 位 size），绕过 Unidbg int-length 截断。
     *                         这是 U11 关卡 A 的补环境尝试，不标 clean。
     */
    public FaeeEmulator(String processName, boolean supportLargeMmap) {
        if (supportLargeMmap) {
            this.largeMmapEmulator = new FaeeAndroid64Emulator(processName);
            this.emulator = largeMmapEmulator;
        } else {
            this.largeMmapEmulator = null;
            this.emulator = com.github.unidbg.linux.android.AndroidEmulatorBuilder.for64Bit()
                    .setProcessName(processName)
                    .build();
        }
        this.memory = emulator.getMemory();
        this.backend = emulator.getBackend();
        log.info("FaeeEmulator created: process={}, backend={}, largeMmap={}",
                processName, backend.getClass().getName(), supportLargeMmap);
    }

    /** 超大 mmap 拦截统计（未启用自定义 emulator 时返回 null）。 */
    public LargeMmapSyscallHandler largeMmapHandler() {
        return largeMmapEmulator == null ? null : largeMmapEmulator.largeMmapHandler();
    }

    /** 创建 FAEE 所需的 Android 运行环境（ DalvikVM / library resolver 等由 AndroidEnvironment 负责）。 */
    public AndroidEnvironment createAndroidEnvironment() {
        return new AndroidEnvironment(emulator);
    }

    public AndroidEmulator raw() {
        return emulator;
    }

    public Backend backend() {
        return backend;
    }

    public Memory memory() {
        return memory;
    }

    @Override
    public void close() throws java.io.IOException {
        emulator.close();
        log.info("FaeeEmulator closed");
    }
}
