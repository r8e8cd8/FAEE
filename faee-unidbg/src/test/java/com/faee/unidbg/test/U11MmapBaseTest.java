package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import org.junit.Test;

/** 探测 Unicorn 后端能接受 8GiB PROT_NONE 映射的低地址基址。纯实验，不伪造。 */
public class U11MmapBaseTest {
    @Test
    public void probeBases() throws Exception {
        long len = 0x1_fffff000L;
        long[] bases = {
                0x0000_0000_8000_0000L,  // 2GB
                0x0000_0001_0000_0000L,  // 4GB
                0x0000_0002_0000_0000L,  // 8GB
                0x0000_0010_0000_0000L,  // 64GB
                0x0000_0100_0000_0000L,  // 1TB（之前成功）
                0x0000_0000_4000_0000L,  // 1GB
        };
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.u11.probe", true)) {
            for (long base : bases) {
                String result;
                try {
                    faee.backend().mem_map(base, len, 0x0);
                    result = "OK";
                } catch (Throwable t) {
                    result = "FAIL " + t.getMessage();
                }
                System.out.println("[probe] base=0x" + Long.toHexString(base) + " -> " + result);
            }
        }
    }
}
