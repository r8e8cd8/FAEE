package com.faee.unidbg;

import com.faee.unidbg.emulator.AndroidEnvironment;
import com.faee.unidbg.emulator.FaeeEmulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * FAEE-Unidbg 命令行入口。
 * U1: 仅支持 smoke 模式 —— 启动/关闭 ARM64 Emulator，验证底层可用。
 */
public final class FaeeMain {

    private static final Logger log = LoggerFactory.getLogger(FaeeMain.class);

    public static void main(String[] args) {
        log.info("FAEE-Unidbg starting...");
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.unidbg")) {
            AndroidEnvironment env = faee.createAndroidEnvironment();
            env.init();
            env.setupStack(1 << 20); // 1MB 栈
            log.info("FAEE-Unidbg smoke OK: emulator initialized, backend={}",
                    faee.backend().getClass().getSimpleName());
        } catch (Exception e) {
            log.error("FAEE-Unidbg failed", e);
            System.exit(1);
        }
        log.info("FAEE-Unidbg exiting normally");
    }
}
