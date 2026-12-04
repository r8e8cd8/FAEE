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

    public FaeeEmulator(String processName) {
        // ARM64 模拟器
        this.emulator = com.github.unidbg.linux.android.AndroidEmulatorBuilder.for64Bit()
                .setProcessName(processName)
                .build();
        this.memory = emulator.getMemory();
        this.backend = emulator.getBackend();
        log.info("FaeeEmulator created: process={}, backend={}", processName, backend.getClass().getName());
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
