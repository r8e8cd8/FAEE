package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.AotDirectEntryExecutor;
import com.faee.unidbg.vm.AotDirectEntryExecutor.CapturedFrame;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Test;

import java.nio.file.Files;
import java.util.Arrays;

import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/**
 * 决定性假设 2：x21/x22/x26/x27 指向的 BSS 表，是 ELF 加载时由 R_AARCH64_RELATIVE
 * 重定位填好的（那 Unidbg loadLibraries 后就有，脱机免费），还是 Dart_Initialize 运行期填的？
 *
 * 方法：在三个 checkpoint 读同一批地址的内存并比较：
 *   C1 = loadLibraries 之后（未 patchFlags、未 Dart_Initialize）
 *   C2 = patchFlags 之后
 *   C3 = Dart_Initialize 之后
 * 若 C1==C3，则 BSS 表与 Dart_Initialize 无关，可由 ELF 加载直接得到 → 假设 2 通过。
 * 若 C1 全零、C3 有值，则必须由 VM 初始化填 → 假设 2 失败。
 */
public class Q3BssCheckpointTest {

    // 来自 Q3SlotProvenanceTest 实测（flutterBase=0x12000000）
    private static final long[] FLT_OFFSETS = {0xe0e000L, 0xacb5b0L, 0xacb6c0L, 0xaea000L, 0xafdd40L};
    private static final String[] NAMES = {"x21(thr)", "x22", "x26", "x27", "x28"};

    @Test
    public void checkpoint() throws Exception {
        assumeTrue(Files.exists(Q3StringParamConstructTest.VM_JSON));
        assumeTrue(Files.exists(Q3StringParamConstructTest.FLUTTER));
        assumeTrue(Files.exists(Q3StringParamConstructTest.LIBAPP));
        VmOffsets off = VmOffsets.load(Q3StringParamConstructTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.bssckpt", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3StringParamConstructTest.FLUTTER, Q3StringParamConstructTest.LIBAPP, true, true);
            Backend backend = faee.backend();
            rt.verifyBinaries();
            rt.loadLibraries();
            long flutterBase = rt.flutterBase();
            System.out.printf("[bssckpt] flutterBase=0x%x%n", flutterBase);

            byte[][] c1 = snapshot(backend, flutterBase);
            System.out.println("[bssckpt] C1 = loadLibraries 后");
            dump(c1);

            rt.verifyInitFingerprint();
            rt.patchFlags();
            byte[][] c2 = snapshot(backend, flutterBase);
            System.out.println("[bssckpt] C2 = patchFlags 后");
            dump(c2);

            assertTrue("关卡 A 必须通过", rt.callDartInitialize(2_000_000).passed);
            byte[][] c3 = snapshot(backend, flutterBase);
            System.out.println("[bssckpt] C3 = Dart_Initialize 后");
            dump(c3);

            // 判定：C1==C3 表示重定位阶段就填好；C1 全零而 C3 非零表示运行期填
            StringBuilder verdict = new StringBuilder();
            for (int i = 0; i < NAMES.length; i++) {
                boolean c1zero = allZero(c1[i]);
                boolean c3zero = allZero(c3[i]);
                boolean same = Arrays.equals(c1[i], c3[i]);
                String v = same ? "★C1==C3（加载期既有，脱机免费）"
                        : c1zero && !c3zero ? "✗C1全零→C3有值（Dart_Initialize 运行期填）"
                        : "C1!=C3（内容变化，需细查）";
                verdict.append(String.format("%s(0x%x): %s%n", NAMES[i], flutterBase + FLT_OFFSETS[i], v));
            }
            System.out.print("[bssckpt] 判定:\n" + verdict);
        }
    }

    private static byte[][] snapshot(Backend backend, long flutterBase) {
        byte[][] out = new byte[FLT_OFFSETS.length][];
        for (int i = 0; i < FLT_OFFSETS.length; i++) {
            try {
                out[i] = backend.mem_read(flutterBase + FLT_OFFSETS[i], 64);
            } catch (Throwable t) {
                out[i] = new byte[64];
            }
        }
        return out;
    }

    private static void dump(byte[][] s) {
        for (int i = 0; i < NAMES.length; i++) {
            StringBuilder hex = new StringBuilder();
            for (int k = 0; k < 32; k++) {
                hex.append(String.format("%02x", s[i][k]));
            }
            System.out.printf("[bssckpt]   %s: %s%n", NAMES[i], hex);
        }
    }

    private static boolean allZero(byte[] a) {
        for (byte b : a) {
            if (b != 0) return false;
        }
        return true;
    }
}
