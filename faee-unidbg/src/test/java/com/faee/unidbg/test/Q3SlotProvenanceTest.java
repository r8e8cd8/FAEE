package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.AotDirectEntryExecutor;
import com.faee.unidbg.vm.AotDirectEntryExecutor.CapturedFrame;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import com.github.unidbg.arm.backend.Backend;
import org.junit.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Paths;

import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/**
 * 指针溯源：必须还原的 Thread 槽各指向哪里？
 * 判定法：取槽值 → 读目标处 256 字节 → (a) 按已知基址分类区域；
 * (b) 在 libapp.so 文件字节里搜原文 —— 命中即 file-backed 只读 image，
 * 静态还原退化为静态查找，无需复刻 VM 加载器。
 */
public class Q3SlotProvenanceTest {

    private static final long[] LS_REQUIRED = {0x50, 0x58, 0x60, 0x88};

    @Test
    public void provenance() throws Exception {
        assumeTrue(Files.exists(Q3StringParamConstructTest.VM_JSON));
        assumeTrue(Files.exists(Q3StringParamConstructTest.LIBAPP));
        VmOffsets off = VmOffsets.load(Q3StringParamConstructTest.VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.q3.slotprov", true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off,
                    Q3StringParamConstructTest.FLUTTER, Q3StringParamConstructTest.LIBAPP, true, true);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            assertTrue(rt.callDartInitialize(2_000_000).passed);

            Backend backend = faee.backend();
            long appBase = rt.appBase();
            long flutterBase = rt.flutterBase();
            long codeStart = appBase + off.snapshot("_kDartVmSnapshotInstructions");
            long codeEnd = appBase + off.snapshot("_kDartIsolateSnapshotInstructions") + off.isoInstrSz();
            long heapReserve = faee.largeMmapHandler().lastAddr();
            long heapBase = heapReserve & 0xFFFFFFFF00000000L;

            final DartVmRuntime.InvokeResult[] res = new DartVmRuntime.InvokeResult[1];
            CapturedFrame f = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> res[0] = rt.invokeClosureWithArgs("_parseEntry", "mobile crash"));
            assertTrue(f.valid());
            long thr = f.regs[3];

            System.out.printf("[prov] flutterBase=0x%x appBase=0x%x code=[0x%x,0x%x) heapReserve=0x%x thr=0x%x%n",
                    flutterBase, appBase, codeStart, codeEnd, heapReserve, thr);

            byte[] libapp = Files.readAllBytes(Q3StringParamConstructTest.LIBAPP);
            byte[] libflutter = Files.readAllBytes(Q3StringParamConstructTest.FLUTTER);

            for (long s : LS_REQUIRED) {
                long v = read8(backend, thr + s);
                String region;
                if (v == 0) {
                    region = "空";
                } else if (v >= flutterBase && v < appBase) {
                    region = String.format("libflutter.so(+0x%x)", v - flutterBase);
                } else if (v >= appBase && v < appBase + 0x4000000) {
                    region = v < codeStart
                            ? String.format("libapp 数据段(+0x%x)", v - appBase)
                            : (v < codeEnd ? "libapp 代码段" : "libapp 尾部");
                } else if (v >= heapBase && v < heapBase + 0x100000000L) {
                    region = String.format("压缩堆(heapBase+0x%x)", v - heapBase);
                } else {
                    region = "未知区域(标量?)";
                }

                StringBuilder q = new StringBuilder();
                String fileHit;
                try {
                    // 读 256B；全零窗口在 libapp.so 里有 11866 处，不能当命中依据。
                    byte[] probe = backend.mem_read(v, 256);
                    int nz = 0;
                    for (byte b : probe) if (b != 0) nz++;
                    for (int i = 0; i < 4; i++) {
                        q.append(String.format("%016x ", read8(backend, v + 8L * i)));
                    }
                    if (nz == 0) {
                        fileHit = "目标 256B 全零 —— file-backed 判定无意义";
                    } else {
                        int ia = indexOf(libapp, probe), ifl = indexOf(libflutter, probe);
                        fileHit = String.format("256B非零=%d libapp=%s libflutter=%s", nz,
                                ia >= 0 ? "偏移0x" + Long.toHexString(ia) + "★file-backed" : "未命中",
                                ifl >= 0 ? "偏移0x" + Long.toHexString(ifl) + "★file-backed" : "未命中");
                        // 逐 qword 非零特征：即使 256B 不全匹配，单个 qword 命中也能暴露 RO image 来源
                        StringBuilder qh = new StringBuilder();
                        for (int i = 0; i < 4; i++) {
                            long qv = read8(backend, v + 8L * i);
                            if (qv == 0) continue;
                            byte[] pat = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(qv).array();
                            int ha = indexOf(libapp, pat), hf = indexOf(libflutter, pat);
                            qh.append(String.format("q%d:app=%s/flt=%s ", i,
                                    ha >= 0 ? "0x" + Long.toHexString(ha) : "-",
                                    hf >= 0 ? "0x" + Long.toHexString(hf) : "-"));
                        }
                        fileHit += " | " + qh;
                    }
                } catch (Throwable t) {
                    fileHit = "读失败: " + t.getClass().getSimpleName();
                    if (q.length() == 0) q.append("(读失败)");
                }
                System.out.printf("[prov] thr+0x%-3x = 0x%-12x 区域=%s%n         %s%n         qwords: %s%n",
                        s, v, region, fileHit, q);
            }

            // 交叉验证：thr 自身所在区域
            String thrRegion = thr >= flutterBase && thr < appBase ? "libflutter"
                    : thr >= appBase ? "libapp" : String.format("其他(0x%x 段)", thr);
            System.out.println("[prov] thr 自身区域: " + thrRegion);
            System.out.printf("[prov] 入口寄存器 x21=0x%x x22=0x%x x26=0x%x x27=0x%x x28=0x%x%n",
                    f.regs[21], f.regs[22], f.regs[26], f.regs[27], f.regs[28]);

            // 稳定性：另一个输入再录一次现场，看必须槽是否同值（同 VM，不同调用）
            final DartVmRuntime.InvokeResult[] res2 = new DartVmRuntime.InvokeResult[1];
            CapturedFrame f2 = AotDirectEntryExecutor.record(backend, codeStart, codeEnd,
                    () -> res2[0] = rt.invokeClosureWithArgs("_parseEntry", "fix: crash"));
            long thr2 = f2.regs[3];
            System.out.printf("[prov] 第二现场 thr=0x%x (首=0x%x) 同址=%b%n", thr2, thr, thr2 == thr);
            if (thr2 == thr) {
                StringBuilder cmp = new StringBuilder();
                for (long s : LS_REQUIRED) {
                    long a = read8(backend, thr + s);
                    // 第二现场已写回当前寄存器，槽值仍是当前 VM 的同一份内存
                    cmp.append(String.format("0x%x:%s ", s, Long.toHexString(a)));
                }
                System.out.println("[prov] 第二现场槽值(当前内存): " + cmp);
            }

            // 决定性诊断：入口关键寄存器指向哪里 + 是否 file-backed
            int[] regs = {21, 22, 26, 27, 28};
            for (int r : regs) {
                long v = f.regs[r];
                String where = v >= flutterBase && v < appBase
                        ? String.format("libflutter.so+0x%x", v - flutterBase)
                        : v >= appBase && v < appBase + 0x4000000
                                ? String.format("libapp+0x%x", v - appBase)
                                : v >= heapBase && v < heapBase + 0x100000000L
                                        ? String.format("压缩堆+0x%x", v - heapBase)
                                        : "外部/标量";
                String hit;
                StringBuilder hex = new StringBuilder();
                try {
                    byte[] probe = backend.mem_read(v, 64);
                    for (byte b : probe) hex.append(String.format("%02x", b));
                    int ia = indexOf(libapp, probe), ifl = indexOf(libflutter, probe);
                    hit = String.format("app=%s flt=%s", ia >= 0 ? "0x" + Long.toHexString(ia) + "★" : "-",
                            ifl >= 0 ? "0x" + Long.toHexString(ifl) + "★" : "-");
                } catch (Throwable t) {
                    hit = "读失败:" + t.getClass().getSimpleName();
                }
                System.out.printf("[prov] x%-2d=0x%-10x %-28s %s bytes=%s%n", r, v, where, hit, hex);
            }
        }
    }

    private static int indexOf(byte[] hay, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= hay.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private static long read8(Backend b, long addr) {
        return ByteBuffer.wrap(b.mem_read(addr, 8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }
}
