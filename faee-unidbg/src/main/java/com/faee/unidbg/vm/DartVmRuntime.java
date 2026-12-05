package com.faee.unidbg.vm;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * U11 阶段 1：在 Unidbg 内复刻 host/faee_host/faee_host.c 的 main，
 * 独立初始化 Dart VM —— 不依赖真机快照。目标是关卡 A：Dart_Initialize 返回 NULL。
 *
 * 设计约束（来自方案）：
 *  - 不改 snapshot 包与 Unicorn 侧代码；本类是并列的新路径。
 *  - 所有偏移来自 .vm.json（官方符号包同源），不写死 App 地址。
 *  - 每一笔补环境进 EnvLedger；带补环境的结果永不标 clean。
 *  - 不在任何阶段伪造结果：失败即记录卡点与异常，如实上报。
 *
 * 注意：真机 faee_host 能跑通是因为它运行在真实 Linux 上（真线程/TLS/信号/mmap）。
 * Unidbg 0.9.9 是用户态 ARM64 模拟，Dart VM 初始化对线程/TLS/信号/syscall 的需求
 * 是否全部满足尚未验证 —— 本类逐步执行并在第一个卡点停下，不假装通关。
 */
public final class DartVmRuntime implements AutoCloseable {

    /** Dart_InitializeParams 当前版本（dart_api.h: DART_INITIALIZE_PARAMS_CURRENT_VERSION）。 */
    private static final int DART_INITIALIZE_PARAMS_CURRENT_VERSION = 9;

    /** Dart_InitializeParams 结构布局（64 位）：共 0x90 字节。 */
    private static final int OFF_VERSION = 0x00;              // int32
    private static final int OFF_VM_SNAPSHOT_DATA = 0x08;     // ptr
    private static final int OFF_VM_SNAPSHOT_INSTR = 0x10;    // ptr
    private static final int OFF_ENTROPY_SOURCE = 0x70;       // fn ptr
    private static final int SIZEOF_PARAMS = 0x90;
    private static final int PARAMS_BUF_SIZE = 0x200;

    private final FaeeEmulator faee;
    private final VmOffsets offsets;
    private final Path libflutter;
    private final Path libapp;
    private final boolean callInitArray;
    private final boolean interpretIrregexp;
    private final EnvLedger ledger = new EnvLedger();
    private final List<String> steps = new ArrayList<>();

    private Module flutterModule;
    private Module appModule;
    private VM vm;

    public DartVmRuntime(FaeeEmulator faee, VmOffsets offsets,
                         Path libflutter, Path libapp,
                         boolean callInitArray, boolean interpretIrregexp) {
        this.faee = faee;
        this.offsets = offsets;
        this.libflutter = libflutter;
        this.libapp = libapp;
        this.callInitArray = callInitArray;
        this.interpretIrregexp = interpretIrregexp;
    }

    public EnvLedger ledger() {
        return ledger;
    }

    public List<String> steps() {
        return new ArrayList<>(steps);
    }

    private void step(String fmt, Object... args) {
        steps.add(args.length == 0 ? fmt : String.format(fmt, args));
    }

    /** 校验两个 SO 的 sha256（来自同源 profile）。返回校验记录；不匹配抛异常。 */
    public List<EnvLedger.Entry> verifyBinaries() throws java.io.IOException {
        List<EnvLedger.Entry> out = new ArrayList<>();
        VmOffsets.ShaCheck f = offsets.verify("libflutter.so", libflutter);
        VmOffsets.ShaCheck a = offsets.verify("libapp.so", libapp);
        step("sha256 flutter=" + f + " ; app=" + a);
        if (f.checked && !f.matched) {
            throw new IllegalStateException("libflutter.so sha256 不匹配: " + f);
        }
        if (a.checked && !a.matched) {
            throw new IllegalStateException("libapp.so sha256 不匹配: " + a);
        }
        return out;
    }

    /** 用 Unidbg 原生加载器加载两个 SO（可选运行 init_array），不走 ElfSegmentMapper。 */
    public void loadLibraries() {
        Memory memory = faee.memory();
        memory.setLibraryResolver(new com.github.unidbg.linux.android.AndroidResolver(23));
        vm = faee.raw().createDalvikVM((File) null);
        vm.setVerbose(false);

        DalvikModule df = vm.loadLibrary(libflutter.toFile(), callInitArray);
        flutterModule = df.getModule();
        step(String.format("libflutter.so base=0x%x size=0x%x", flutterModule.base, flutterModule.size));

        DalvikModule da = vm.loadLibrary(libapp.toFile(), false);
        appModule = da.getModule();
        step(String.format("libapp.so base=0x%x size=0x%x", appModule.base, appModule.size));

        if (callInitArray) {
            // init_array 是 VM runtime 自身初始化的一部分，属蓝本既有行为，记为已知。
            ledger.memoryPatch("init_array", "libflutter init_array 由 Unidbg 加载器执行", true);
        }
    }

    public long flutterBase() {
        if (flutterModule == null) {
            throw new IllegalStateException("libflutter.so 未加载");
        }
        return flutterModule.base;
    }

    public long appBase() {
        if (appModule == null) {
            throw new IllegalStateException("libapp.so 未加载");
        }
        return appModule.base;
    }

    /** 校验 Dart_Initialize 前 32 字节指纹（机器码，防止偏移指错版本）。 */
    public boolean verifyInitFingerprint() {
        byte[] expected = offsets.dartInitFirst32();
        byte[] actual = faee.backend().mem_read(flutterBase() + offsets.api("Dart_Initialize"), 32);
        boolean ok = java.util.Arrays.equals(expected, actual);
        step("Dart_Initialize 指纹 " + (ok ? "一致" : "不符")
                + " expected=" + hex(expected) + " actual=" + hex(actual));
        return ok;
    }

    /** 打 flags：initialized_=1、precompiled_mode=1，可选 interpret_irregexp。 */
    public void patchFlags() {
        byte[] one = {1};
        long fi = flutterBase() + offsets.flag("initialized_");
        byte[] oldI = faee.backend().mem_read(fi, 1);
        faee.backend().mem_write(fi, one);
        ledger.flag("Flags::initialized_", String.format("0x%x: %d->1", fi, oldI[0] & 0xff));
        step("Flags::initialized_ @0x%x = 1", fi);

        long fp = flutterBase() + offsets.flag("precompiled_mode");
        byte[] oldP = faee.backend().mem_read(fp, 1);
        faee.backend().mem_write(fp, one);
        ledger.flag("FLAG_precompiled_mode", String.format("0x%x: %d->1", fp, oldP[0] & 0xff));
        step("FLAG_precompiled_mode @0x%x = 1", fp);

        if (interpretIrregexp) {
            long fr = flutterBase() + offsets.flag("interpret_irregexp");
            byte[] oldR = faee.backend().mem_read(fr, 1);
            faee.backend().mem_write(fr, one);
            ledger.flag("FLAG_interpret_irregexp", String.format("0x%x: %d->1", fr, oldR[0] & 0xff));
            step("FLAG_interpret_irregexp @0x%x = 1", fr);
        }
    }

    /**
     * 关卡 A：调用 Dart_Initialize，返回错误串地址（NULL=成功）。
     *
     * 构造 Dart_InitializeParams：version=9，vm_snapshot_data/instr 指向 libapp 基址+偏移，
     * entropy_source 指向一页 RWX 中的 `mov w0,#1; ret` 桩（返回 true，不伪造随机内容）。
     * 其余回调全 NULL（E3-2 结论，与 faee_host.c 一致）。
     */
    public GateAResult callDartInitialize(long maxInsns) {
        GateAResult res = new GateAResult();
        final long[] svcCount = {0};
        final long[] lastMmapLen = {0};
        try {
            // RWX 页：放 params 结构 + entropy 桩
            UnidbgPointer block = faee.memory().mmap(PARAMS_BUF_SIZE, UnicornConst.UC_PROT_ALL);
            long base = block.peer;
            ledger.memoryMap("params+entropy RWX 页", String.format("0x%x size=0x%x", base, PARAMS_BUF_SIZE), 0L);
            step("RWX 页 @0x%x", base);

            long params = base;
            long stub = base + 0x100;
            // entropy 桩: mov w0,#1 ; ret  -> bool true
            byte[] entropyStub = new byte[]{
                    0x20, 0x00, (byte) 0x80, 0x52,  // mov w0, #1
                    (byte) 0xc0, 0x03, 0x5f, (byte) 0xd6   // ret
            };
            faee.backend().mem_write(stub, entropyStub);
            ledger.symbolStub("entropy_source", "mov w0,#1; ret @0x" + Long.toHexString(stub));

            // 清零 params 区
            faee.backend().mem_write(params, new byte[SIZEOF_PARAMS]);
            writeLong(params + OFF_VERSION, DART_INITIALIZE_PARAMS_CURRENT_VERSION & 0xffffffffL);
            writeLong(params + OFF_VM_SNAPSHOT_DATA, appBase() + offsets.snapshot("_kDartVmSnapshotData"));
            writeLong(params + OFF_VM_SNAPSHOT_INSTR, appBase() + offsets.snapshot("_kDartVmSnapshotInstructions"));
            writeLong(params + OFF_ENTROPY_SOURCE, stub);
            step("params @0x%x version=%d vmData=0x%x vmInstr=0x%x entropy=0x%x",
                    params, DART_INITIALIZE_PARAMS_CURRENT_VERSION,
                    appBase() + offsets.snapshot("_kDartVmSnapshotData"),
                    appBase() + offsets.snapshot("_kDartVmSnapshotInstructions"), stub);

            // 调用 Dart_Initialize：x0 = params 指针
            long fn = flutterBase() + offsets.api("Dart_Initialize");
            step("调用 Dart_Initialize @0x%x", fn);
            Emulator<?> emu = faee.raw();
            // U11 诊断：Dart_Initialize 通过 64 位 mmap 后会走更长的初始化路径，
            // 默认 Unicorn 超时（~1.7s）会在第 13 个 syscall 截断执行，必须显式放宽。
            // 这里只影响诊断执行时长，不改变执行语义；真实返回值仍如实记录。
            emu.setTimeout(20_000L);
            step("Dart_Initialize 诊断超时设为 20000ms");

            // 诊断 SVC hook：记录 syscall 号 + x0..x5 + PC/LR，定位卡点（不改执行语义）。
            com.github.unidbg.arm.backend.InterruptHook diagHook =
                    new com.github.unidbg.arm.backend.InterruptHook() {
                @Override
                public void hook(com.github.unidbg.arm.backend.Backend b, int intno, int swi, Object user) {
                    svcCount[0]++;
                    if (svcCount[0] <= 40) {
                        long nr = reg(b, 8);   // x8 = syscall number on ARM64
                        long x1 = reg(b, 1);
                        if (nr == 222) {
                            lastMmapLen[0] = x1;   // mmap length
                        }
                        long pc = reg(b, Arm64Const.UC_ARM64_REG_PC);
                        step("SVC#%d nr=%d x0=0x%x x1=0x%x x2=0x%x x3=0x%x pc=0x%x lr=0x%x",
                                svcCount[0], nr, reg(b, 0), x1, reg(b, 2), reg(b, 3),
                                pc, reg(b, Arm64Const.UC_ARM64_REG_LR));
                        // U11 诊断：捕获 Dart 写向 stderr 的 FATAL 信息（只读，不改语义）。
                        if (WriteTraceHook.isWriteSyscall(nr)) {
                            String trace = WriteTraceHook.capture(b, nr, pc);
                            res.writeTraces.add(trace);
                            step("  %s", trace);
                        }
                    }
                }
                @Override public void onAttach(com.github.unidbg.arm.backend.UnHook u) { }
                @Override public void detach() { }
            };
            faee.backend().hook_add_new(diagHook, null);

            Number ret = flutterModule.callFunction(emu, fn - flutterModule.base, params);
            long err = ret == null ? -1 : ret.longValue();
            res.returned = true;
            res.errorPtr = err;
            res.passed = err == 0L;
            step("Dart_Initialize 返回 0x%x (%s)", err, res.passed ? "NULL=关卡A通过" : "非NULL=错误串");
            if (err != 0L) {
                try {
                    res.errorText = readCString(err);
                } catch (Throwable ignored) {
                    res.errorText = "(无法读取错误串)";
                }
            }
        } catch (Throwable t) {
            res.returned = false;
            res.passed = false;
            res.exception = t;
            step("Dart_Initialize 抛异常: " + t.getClass().getSimpleName() + ": " + t.getMessage());
        }
        // U11 关卡 A 补环境记账：超大 mmap 拦截属于非白名单 syscall 改动，必须如实入账。
        com.faee.unidbg.emulator.LargeMmapSyscallHandler lm = faee.largeMmapHandler();
        if (lm != null && lm.intercepted() > 0) {
            res.largeMmapIntercepted = lm.intercepted();
            res.largeMmapAddr = lm.lastAddr();
            res.largeMmapLength = lm.lastLength();
            ledger.syscall("large_mmap_64bit",
                    String.format("拦截 %d 次 nr=222 length=0x%x → backend.mem_map base=0x%x%s",
                            lm.intercepted(), lm.lastLength(), lm.lastAddr(),
                            lm.lastError() == null ? "" : " error=" + lm.lastError()),
                    0L);
            step("超大 mmap 拦截 %d 次 last=0x%x @0x%x",
                    lm.intercepted(), lm.lastLength(), lm.lastAddr());
        }
        if (lm != null && lm.fixedRemapIntercepted() > 0) {
            res.fixedRemapIntercepted = lm.fixedRemapIntercepted();
            res.fixedRemapAddr = lm.lastFixedRemapAddr();
            res.fixedRemapLength = lm.lastFixedRemapLength();
            res.fixedRemapProt = lm.lastFixedRemapProt();
            ledger.syscall("mmap_fixed_remap",
                    String.format("MAP_FIXED 落在保留区内改用 mem_protect：%d 次 addr=0x%x len=0x%x prot=%d",
                            res.fixedRemapIntercepted, res.fixedRemapAddr,
                            res.fixedRemapLength, res.fixedRemapProt), 0L);
            step("mmap MAP_FIXED 等价 mprotect %d 次 addr=0x%x len=0x%x prot=%d",
                    res.fixedRemapIntercepted, res.fixedRemapAddr, res.fixedRemapLength, res.fixedRemapProt);
        }
        if (lm != null && lm.prctlIntercepted() > 0) {
            res.prctlIntercepted = lm.prctlIntercepted();
            res.prctlOption = lm.lastPrctlOption();
            res.prctlBuffer = lm.lastPrctlBuffer();
            ledger.syscall("prctl_PR_GET_NAME",
                    String.format("Unidbg 0.9.9 未实现 nr=167；补 option=%d buf=0x%x 写线程名 %d 次",
                            res.prctlOption, res.prctlBuffer, res.prctlIntercepted), 0L);
            step("prctl PR_GET_NAME 补环境 %d 次 buf=0x%x", res.prctlIntercepted, res.prctlBuffer);
        }
        res.ledgerSnapshot = ledger.report();
        res.steps = new ArrayList<>(steps);
        res.svcCount = svcCount[0];
        res.lastMmapLen = lastMmapLen[0];
        res.classify();
        return res;
    }

    private String readCString(long addr) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 512; i++) {
            byte[] b = faee.backend().mem_read(addr + i, 1);
            if (b[0] == 0) {
                break;
            }
            sb.append((char) (b[0] & 0xff));
        }
        return sb.toString();
    }

    private static long reg(com.github.unidbg.arm.backend.Backend b, int index) {
        // X0..X28 寄存器编号在 ARM64 Const 中连续
        Number v = b.reg_read(Arm64Const.UC_ARM64_REG_X0 + index);
        return v == null ? 0 : v.longValue();
    }

    private void writeLong(long addr, long value) {
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) {
            b[i] = (byte) (value >>> (i * 8));
        }
        faee.backend().mem_write(addr, b);
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(b.length, 32); i++) {
            sb.append(String.format("%02x", b[i] & 0xff));
        }
        return sb.toString();
    }

    /** 关卡 A 失败的根因分类（实测证据驱动，不猜测）。 */
    public enum Blocker {
        NONE,
        SHA_MISMATCH,
        SO_LOAD_FAILED,
        FINGERPRINT_MISMATCH,
        /** Dart VirtualMemory::Reserve 请求 >4GB PROT_NONE 区，Unidbg 0.9.9 Memory.mmap2 的 length 为 int 无法表达。 */
        LARGE_MMAP_UNSUPPORTED,
        /** 超大 mmap 已被 64 位拦截接管，但 Dart 初始化仍失败（更深的 TLS/线程/信号墙）。 */
        LARGE_MMAP_HANDLED_DEEPER_BLOCKER,
        UNKNOWN
    }

    /** 关卡 A 结果：passed=true 仅当 Dart_Initialize 真的返回 NULL。 */
    public static final class GateAResult {
        public boolean returned;
        public boolean passed;
        public long errorPtr;
        public String errorText;
        public Throwable exception;
        public String ledgerSnapshot;
        public List<String> steps;
        public long svcCount;
        public long lastMmapLen;
        /** U11 补环境：被 64 位拦截接管的超大 mmap 次数（0=未启用或未触发）。 */
        public long largeMmapIntercepted = 0;
        public long largeMmapAddr = 0;
        public long largeMmapLength = 0;
        /** U11 诊断：write/writev 捕获的输出内容（Dart FATAL 信息），只读不改语义。 */
        public List<String> writeTraces = new ArrayList<>();
        /** U11 补环境：保留区内 MAP_FIXED mmap 改用 mem_protect 的次数。 */
        public long fixedRemapIntercepted = 0;
        public long fixedRemapAddr = 0;
        public long fixedRemapLength = 0;
        public long fixedRemapProt = 0;
        /** U11 补环境：Unidbg 0.9.9 未实现的 prctl(PR_GET_NAME) 次数。 */
        public long prctlIntercepted = 0;
        public int prctlOption = -1;
        public long prctlBuffer = 0;
        public Blocker blocker = Blocker.NONE;

        /** 从异常链与 SVC 轨迹判定根因。证据：nr=222 mmap + length 0x1fffff000。 */
        void classify() {
            Throwable t = exception;
            String msg = "";
            while (t != null) {
                if (t.getMessage() != null) {
                    msg += t.getMessage() + " | ";
                }
                t = t.getCause();
            }
            // Dart VirtualMemory::Reserve 保留 >4GB：smap length = 0x1fffff000，超出 mmap2(int length)。
            // 关卡 A 真实返回 NULL 时无 blocker（补环境入账，但分类必须如实为 NONE）。
            if (passed) {
                blocker = Blocker.NONE;
            } else if (largeMmapIntercepted > 0 && largeMmapAddr != 0) {
                blocker = Blocker.LARGE_MMAP_HANDLED_DEEPER_BLOCKER;
            } else if (lastMmapLen >= 0x100000000L) {
                blocker = Blocker.LARGE_MMAP_UNSUPPORTED;
            } else if (msg.contains("mem_map") && msg.contains("size=0")) {
                blocker = Blocker.LARGE_MMAP_UNSUPPORTED;
            } else if (msg.toLowerCase().contains("sha") || msg.contains("不匹配")) {
                blocker = Blocker.SHA_MISMATCH;
            } else if (msg.contains("dlopen") || msg.contains("loadLibrary")) {
                blocker = Blocker.SO_LOAD_FAILED;
            } else if (!msg.isEmpty()) {
                blocker = Blocker.UNKNOWN;
            }
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append("关卡A passed=").append(passed).append(" returned=").append(returned)
                    .append(" blocker=").append(blocker)
                    .append(" svc=").append(svcCount)
                    .append(" mmapLen=0x").append(Long.toHexString(lastMmapLen))
                    .append(" largeMmapIntercept=").append(largeMmapIntercepted)
                    .append(" fixedRemap=").append(fixedRemapIntercepted)
                    .append(" prctlIntercept=").append(prctlIntercepted);
            if (largeMmapIntercepted > 0) {
                sb.append(" mapped=0x").append(Long.toHexString(largeMmapAddr))
                        .append(" len=0x").append(Long.toHexString(largeMmapLength));
            }
            if (errorPtr != 0) {
                sb.append(" errorPtr=0x").append(Long.toHexString(errorPtr))
                        .append(" error=").append(errorText);
            }
            if (exception != null) {
                sb.append(" exception=").append(exception.getClass().getSimpleName())
                        .append(": ").append(exception.getMessage());
            }
            return sb.toString();
        }
    }

    @Override
    public void close() {
        // FaeeEmulator 由调用方持有并关闭；这里只释放 VM 引用。
        vm = null;
    }
}
