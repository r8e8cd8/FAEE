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

    /** 版本来自 profile 的 initialize_params_version（dart_api.h 宏随 Dart 版本变）。 */

    /** Dart_InitializeParams 结构布局（64 位）v8/v9/v10：共 0x90 字节，带 vm_snapshot 两字段。 */
    private static final int OFF_VERSION = 0x00;              // int32
    private static final int OFF_VM_SNAPSHOT_DATA = 0x08;     // ptr
    private static final int OFF_VM_SNAPSHOT_INSTR = 0x10;    // ptr
    private static final int OFF_ENTROPY_SOURCE = 0x70;       // fn ptr
    private static final int SIZEOF_PARAMS = 0x90;
    /** Dart 3.13+ (v11) 结构：vm_snapshot 两字段被移除，其余字段前移 16 字节。
     *  version=0x00, create_group=0x08, initialize_isolate=0x10, ... entropy=0x60,
     *  get_service_assets=0x68, start_kernel_isolate=0x70(bool), code_observer=0x78, size=0x80。 */
    private static final int V11_OFF_ENTROPY_SOURCE = 0x60;
    private static final int V11_SIZEOF_PARAMS = 0x80;
    /** 该版本起 params 不再接收 vm_snapshot_data/instructions（Dart 官方 dart_api.h 确认）。 */
    private static final int PARAMS_V11 = 11;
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
    /** callDartInitialize 真实返回 NULL 后才允许进入函数级调用。 */
    private boolean initialized;
    /** 调用期 scratch 页：C 字符串、错误缓冲、参数数组。 */
    private long scratch;
    /** 独立 VM 内创建的 isolate。 */
    private long isolate;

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

    /** 诊断专用：profile 仍带 null_ 哨兵时读其运行时值，否则返回 0（Q1 后该字段可选）。 */
    private long nullSentinelOrZero() {
        return offsets.hasSentinel("null_")
                ? readU64(flutterBase() + offsets.sentinel("null_")) : 0L;
    }

    /**
     * null_ 消融诊断（不依赖任何已有 handle）：建 isolate 后立刻用 Dart_NewStringFromCString
     * 造一个对象，取其 heapBase，与哨兵推出的值对比。
     */
    public String heapBaseFromNewString() {
        String prep = prepareIsolate();
        if (prep != null) {
            return "prepareIsolate 失败: " + prep;
        }
        callApi("Dart_EnterScope");
        long h = handleApi("Dart_NewStringFromCString", cstr("faee"));
        long nullPtr = nullSentinelOrZero();
        long obj = (h == 0) ? 0 : readU64(h);
        callApi("Dart_ExitScope");
        if (h == 0 || isError(h)) {
            return "Dart_NewStringFromCString 失败: " + errorText(h);
        }
        long fromSentinel = nullPtr & 0xFFFFFFFF00000000L;
        long fromApi = obj & 0xFFFFFFFF00000000L;
        step("heapBase(新字符串) 对比: 哨兵 -> 0x%x；handle=0x%x obj=0x%x -> 0x%x",
                fromSentinel, h, obj, fromApi);
        return String.format("sentinel=0x%x api=0x%x equal=%b handleObj=0x%x",
                fromSentinel, fromApi, fromSentinel == fromApi, obj);
    }

    private long cachedHeapBase;
    private String heapBaseSource = "未解析";
    /** 脱机冷启动时由调用方静态注入的 heapBase（0=未注入，走 reserve 路径）。 */
    private long heapBaseOverride = 0;

    /** 脱机模式：设置 heapBase（来自 snapshot/profile 的静态 reserve 基址），无需 Dart_Initialize。 */
    public void setHeapBaseOverride(long base) {
        this.heapBaseOverride = base;
        this.cachedHeapBase = base;
        this.heapBaseSource = "脱机静态注入 0x" + Long.toHexString(base);
    }

    /**
     * 压缩指针 heapBase。默认取模拟器自己拦截的 8GiB compressed-heap reserve 基址
     * （零符号依赖、零 Dart 对象分配，不污染堆布局）；Q1 后 null_ 哨兵不再是运行期必需。
     *
     * FAEE_ABLATION 含 "usesentinel" 时强制回到旧的 null_ 哨兵路径，用于等价性对照/回归。
     *
     * 为什么不用 Dart_NewStringFromCString 造对象取：那会在堆里多占 0x20 字节，改变后续对象地址，
     * 使 _newEmpty 返回对象的 raw 字节与真机 oracle 不一致（实测 4902c802 -> 6902c802）。
     */
    private long heapBase() {
        if (cachedHeapBase != 0) {
            return cachedHeapBase;
        }
        // 脱机冷启动：没有 Dart_Initialize 触发的 8GiB reserve，调用方按 profile 静态喂 heapBase。
        // 与 reserve 路径共用同一个 cachedHeapBase 缓存，解码/引用解引用逻辑不变。
        if (heapBaseOverride != 0) {
            cachedHeapBase = heapBaseOverride;
            heapBaseSource = "脱机静态注入 0x" + Long.toHexString(heapBaseOverride);
            step("heapBase=0x%x 来源=%s", cachedHeapBase, heapBaseSource);
            return cachedHeapBase;
        }
        if (ablationSkip("usesentinel")) {
            long nullPtr = readU64(flutterBase() + offsets.sentinel("null_"));
            cachedHeapBase = nullPtr & 0xFFFFFFFF00000000L;
            heapBaseSource = "null_ 哨兵 0x" + Long.toHexString(nullPtr) + "（对照路径）";
        } else {
            com.faee.unidbg.emulator.LargeMmapSyscallHandler lm = faee.largeMmapHandler();
            long reserve = (lm == null) ? 0 : lm.lastAddr();
            if (reserve == 0) {
                throw new IllegalStateException(
                        "heapBase: compressed-heap reserve 未发生，lastAddr=0，无法取基址");
            }
            // 3.12+ guard+heap 布局：真 heap 在 reserve+32GiB，不能再用 reserve 起点当 heapBase，
            // 否则所有 compressed pointer 解引用都会偏 32GiB（对象头全读成 0）。
            long heap = (lm != null && lm.lastHeapBase() != 0)
                    ? lm.lastHeapBase() : reserve;
            cachedHeapBase = heap & 0xFFFFFFFF00000000L;
            heapBaseSource = (lm != null && lm.isDart3Layout() ? "72GiB reserve(+32G guard) " : "8GiB reserve ")
                    + "lastAddr=0x" + Long.toHexString(reserve)
                    + " heapBase=0x" + Long.toHexString(cachedHeapBase);
            // 若旧 profile 仍带哨兵，做一次只读交叉校验；不一致要报出来，不静默。
            if (offsets.hasSentinel("null_")) {
                long nullPtr = readU64(flutterBase() + offsets.sentinel("null_"));
                long fromSentinel = nullPtr & 0xFFFFFFFF00000000L;
                if (fromSentinel != cachedHeapBase) {
                    step("警告: null_ 哨兵推出 0x%x 与 reserve 0x%x 不一致",
                            fromSentinel, cachedHeapBase);
                }
            }
        }
        step("heapBase=0x%x 来源=%s", cachedHeapBase, heapBaseSource);
        return cachedHeapBase;
    }

    /** heapBase 的实际来源（测试用于断言不依赖 null_ 哨兵）。 */
    public String heapBaseSource() {
        return heapBaseSource;
    }

    /**
     * Q1 等价性诊断：同时给出 null_ 哨兵推出的 heapBase 与模拟器 8GiB reserve 基址，
     * 供测试断言二者相等。只在诊断时读哨兵；主链 heapBase() 在消融模式下完全不读它。
     */
    public String heapBaseReserveComparison() {
        long nullPtr = nullSentinelOrZero();
        long fromSentinel = nullPtr & 0xFFFFFFFF00000000L;
        com.faee.unidbg.emulator.LargeMmapSyscallHandler lm = faee.largeMmapHandler();
        long reserve = (lm == null) ? 0 : lm.lastAddr();
        long heap = (lm != null && lm.lastHeapBase() != 0) ? lm.lastHeapBase() : reserve;
        long fromReserve = heap & 0xFFFFFFFF00000000L;
        step("heapBase 等价性: null_哨兵 0x%x -> 0x%x；reserve 0x%x heap 0x%x -> 0x%x",
                nullPtr, fromSentinel, reserve, heap, fromReserve);
        return String.format("sentinel=0x%x reserve=0x%x equal=%b nullPtr=0x%x lastAddr=0x%x",
                fromSentinel, fromReserve,
                reserve != 0 && fromSentinel == fromReserve, nullPtr, reserve);
    }

    public String heapBaseReport(long anyHandle) {
        long nullPtr = nullSentinelOrZero();
        long fromSentinel = nullPtr & 0xFFFFFFFF00000000L;
        if (anyHandle == 0 || isError(anyHandle)) {
            return "给定 handle 无效: " + errorText(anyHandle);
        }
        long handle = anyHandle;
        long obj = readU64(handle);
        long fromApi = obj & 0xFFFFFFFF00000000L;
        step("heapBase 对比: 哨兵 null_=0x%x -> 0x%x；handle=0x%x obj=0x%x -> 0x%x",
                nullPtr, fromSentinel, handle, obj, fromApi);
        return String.format("sentinel=0x%x api=0x%x equal=%b nullPtr=0x%x handleObj=0x%x",
                fromSentinel, fromApi, fromSentinel == fromApi, nullPtr, obj);
    }

    /** N1 消融：FAEE_ABLATION 含 "flags" 时跳过 patchFlags，含 "dlrt" 时跳过 patchDlrtSlots。 */
    private static boolean ablationSkip(String key) {
        String a = System.getenv("FAEE_ABLATION");
        return a != null && a.toLowerCase(java.util.Locale.ROOT).contains(key);
    }

    /** 打 flags：initialized_=1、precompiled_mode=1，可选 interpret_irregexp。 */
    public void patchFlags() {
        if (ablationSkip("flags")) {
            ledger.flag("Flags::initialized_", "N1消融: 跳过");
            ledger.flag("FLAG_precompiled_mode", "N1消融: 跳过");
            step("N1消融: 跳过 patchFlags（initialized_/precompiled_mode 不写）");
            return;
        }
        byte[] one = {1};
        if (!ablationSkip("init")) {
            long fi = flutterBase() + offsets.flag("initialized_");
            byte[] oldI = faee.backend().mem_read(fi, 1);
            faee.backend().mem_write(fi, one);
            ledger.flag("Flags::initialized_", String.format("0x%x: %d->1", fi, oldI[0] & 0xff));
            step("Flags::initialized_ @0x%x = 1", fi);
        } else {
            ledger.flag("Flags::initialized_", "N1消融: 跳过");
        }

        if (!ablationSkip("pre")) {
            long fp = flutterBase() + offsets.flag("precompiled_mode");
            byte[] oldP = faee.backend().mem_read(fp, 1);
            faee.backend().mem_write(fp, one);
            ledger.flag("FLAG_precompiled_mode", String.format("0x%x: %d->1", fp, oldP[0] & 0xff));
            step("FLAG_precompiled_mode @0x%x = 1", fp);
        } else {
            ledger.flag("FLAG_precompiled_mode", "N1消融: 跳过");
        }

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

            // 清零 params 区；版本按 profile 的 Dart 版本写入（3.6.2=8 / 3.11.5=9 / 3.12=10 / 3.13=11）
            int paramsVersion = offsets.initializeParamsVersion();
            boolean v11 = paramsVersion >= PARAMS_V11;
            int paramsSize = v11 ? V11_SIZEOF_PARAMS : SIZEOF_PARAMS;
            faee.backend().mem_write(params, new byte[paramsSize]);
            writeLong(params + OFF_VERSION, paramsVersion & 0xffffffffL);
            if (v11) {
                // Dart 3.13+ (v11)：vm_snapshot_data/instructions 字段已移除，回调字段前移 16 字节。
                // 只写 version + entropy；create_group 等保持 NULL（关卡 A 只初始化 VM，不建 isolate）。
                writeLong(params + V11_OFF_ENTROPY_SOURCE, stub);
                step("params @0x%x version=%d (v11 新布局, 无 snapshot 字段) entropy=0x%x",
                        params, paramsVersion, stub);
            } else {
                writeLong(params + OFF_VM_SNAPSHOT_DATA, appBase() + offsets.snapshot("_kDartVmSnapshotData"));
                writeLong(params + OFF_VM_SNAPSHOT_INSTR, appBase() + offsets.snapshot("_kDartVmSnapshotInstructions"));
                writeLong(params + OFF_ENTROPY_SOURCE, stub);
                step("params @0x%x version=%d vmData=0x%x vmInstr=0x%x entropy=0x%x",
                        params, paramsVersion,
                        appBase() + offsets.snapshot("_kDartVmSnapshotData"),
                        appBase() + offsets.snapshot("_kDartVmSnapshotInstructions"), stub);
            }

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
            initialized = res.passed;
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
                    String.format("Unidbg 0.9.9 prctl 缺 option=%d；补 buf=0x%x 写线程名 %d 次",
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

    // ---------------------------------------------------------------- 函数级调用（U11 第二阶段）

    private long ensureScratch() {
        if (scratch == 0) {
            UnidbgPointer block = faee.memory().mmap(0x1000, UnicornConst.UC_PROT_ALL);
            scratch = block.peer;
            ledger.memoryMap("invoke scratch", String.format("0x%x size=0x1000", scratch), 0L);
            step("invoke scratch @0x%x", scratch);
        }
        return scratch;
    }

    /** 在 scratch 页写一个 NUL 结尾 C 字符串，返回地址。 */
    private long cstr(String s) {
        long base = ensureScratch();
        long addr = base + 0x400 + (cstrNext++ & 0x1f) * 0x40;
        byte[] bytes = s.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] buf = new byte[bytes.length + 1];
        System.arraycopy(bytes, 0, buf, 0, bytes.length);
        faee.backend().mem_write(addr, buf);
        return addr;
    }

    private int cstrNext = 0;

    private long readU64(long addr) {
        byte[] b = faee.backend().mem_read(addr, 8);
        long v = 0;
        for (int i = 0; i < 8; i++) {
            v |= ((long) (b[i] & 0xff)) << (8 * i);
        }
        return v;
    }

    private int readU32(long addr) {
        byte[] b = faee.backend().mem_read(addr, 4);
        return (b[0] & 0xff) | ((b[1] & 0xff) << 8) | ((b[2] & 0xff) << 16) | ((b[3] & 0xff) << 24);
    }

    private int cidAt(long obj) {
        return (readU32(obj) >>> 12) & 0xFFFFF;
    }

    /** Dart compressed tagged pointer（低 1 位为 tag）→ 完整堆地址。 */
    private long derefCompressed(long heapBase, int tagged) {
        return (heapBase | (tagged & 0xffffffffL)) - 1L;
    }

    /** 读取 OneByteString（cid=94）；失败返回 null，不抛异常、不中断扫描。 */
    private String readDartString(long heapBase, int tagged) {
        if ((tagged & 1) == 0) {
            return null;
        }
        try {
            long u = derefCompressed(heapBase, tagged);
            if (cidAt(u) != 94) {
                return null;
            }
            int len = readU32(u + 8) >> 1;
            if (len < 0 || len > 4096) {
                return null;
            }
            byte[] bytes = faee.backend().mem_read(u + 0x10, len);
            char[] chars = new char[len];
            for (int i = 0; i < len; i++) {
                int c = bytes[i] & 0xff;
                chars[i] = (c >= 32 && c < 127) ? (char) c : '?';
            }
            return new String(chars);
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * 在 snapshot data 区扫描真实 Closure 对象（cid=57），按 Function.name 子串匹配。
     * 这是 faee_host E9.3b 的离线等价实现：只读扫描，不修改堆对象。
     */
    private long findClosureTagged(String want) {
        long heapBase = heapBase();
        long[] ranges = {
                appBase() + offsets.snapshot("_kDartIsolateSnapshotData"),
                appBase() + offsets.snapshot("_kDartIsolateSnapshotInstructions"),
                appBase() + offsets.snapshot("_kDartVmSnapshotData"),
                appBase() + offsets.snapshot("_kDartVmSnapshotInstructions")
        };
        // 两段：[start0,end0) 为 ISO data，[start1,end1) 为 VM data（止于 ISO data 起点）。
        long[][] regions = {
                {ranges[0], ranges[1]},
                {ranges[2], ranges[0]}
        };
        step("Closure 扫描 heapBase=0x%x(%s) ISO=[0x%x,0x%x) VM=[0x%x,0x%x)",
                heapBase, heapBaseSource, ranges[0], ranges[1], ranges[2], ranges[0]);
        int nClosure = 0;
        java.util.List<String> samples = new ArrayList<>();
        for (long[] region : regions) {
            long start = region[0];
            long end = region[1];
            if (end <= start) {
                continue;
            }
            final int chunkSize = 0x10000;
            for (long p = start; p + 4 <= end; p += chunkSize) {
                int take = (int) Math.min(chunkSize, end - p);
                byte[] chunk;
                try {
                    chunk = faee.backend().mem_read(p, take);
                } catch (Throwable t) {
                    continue;
                }
                for (int i = 0; i + 4 <= chunk.length; i += 4) {
                    int v = (chunk[i] & 0xff) | ((chunk[i + 1] & 0xff) << 8)
                            | ((chunk[i + 2] & 0xff) << 16) | ((chunk[i + 3] & 0xff) << 24);
                    if ((v & 1) == 0) {
                        continue;
                    }
                    try {
                        long obj = derefCompressed(heapBase, v);
                        if (cidAt(obj) != 57) { // Closure
                            continue;
                        }
                        nClosure++;
                        int fc = readU32(obj + 0x14);
                        if ((fc & 1) == 0) {
                            continue;
                        }
                        long fn = derefCompressed(heapBase, fc);
                        if (cidAt(fn) != 7) { // Function
                            continue;
                        }
                        String nm = readDartString(heapBase, readU32(fn + 0x18));
                        if (nm != null && samples.size() < 12) {
                            samples.add(nm);
                        }
                        if (nm != null && nm.contains(want)) {
                            step("找到 Closure name=%s tagged=0x%x obj=0x%x", nm,
                                    heapBase | (v & 0xffffffffL), obj);
                            return heapBase | (v & 0xffffffffL);
                        }
                    } catch (Throwable ignored) {
                        // 扫描期读失败属正常（非对象数据），继续。
                    }
                }
            }
        }
        step("Closure 扫描结束 candidates=%d samples=%s", nClosure, samples);
        return 0;
    }

    /**
     * 直接在 compressed heap 上按 8 字节扫描对象头（cid=57 Closure），
     * snapshot data 只是序列化流，真正的堆对象在 isolate 创建后才落在 heap 区。
     */
    private long findClosureInHeap(String want) {
        long heapBase = heapBase();
        // 2026-12-08 诊断：原注释写"4GiB"但常量 0x4000_0000 实为 1GiB。已用
        // faee.heap.scan.limit=0x100000000 扫满 4GiB 对照，awfar 仍 candidates=0，
        // 故排除"堆对象落在 1-4GiB 区间"的可能。默认保留 1GiB 避免性能退化，
        // 仅在诊断时通过系统属性放大。
        final long limit = Long.getLong("faee.heap.scan.limit", 0x4000_0000L);
        int nClosure = 0;
        java.util.List<String> samples = new ArrayList<>();
        step("Heap Closure 扫描 [0x%x,0x%x) limit=0x%x", heapBase, heapBase + limit, limit);
        for (long base = heapBase; base < heapBase + limit; base += 0x10000) {
            byte[] chunk;
            try {
                chunk = faee.backend().mem_read(base, 0x10000);
            } catch (Throwable t) {
                continue; // 未提交页，正常
            }
            for (int i = 0; i + 8 <= chunk.length; i += 8) {
                int tag = (chunk[i] & 0xff) | ((chunk[i + 1] & 0xff) << 8)
                        | ((chunk[i + 2] & 0xff) << 16) | ((chunk[i + 3] & 0xff) << 24);
                if (((tag >>> 12) & 0xFFFFF) != 57) {
                    continue;
                }
                long obj = base + i;
                nClosure++;
                try {
                    int fc = readU32(obj + 0x14);
                    if ((fc & 1) == 0) {
                        continue;
                    }
                    long fn = derefCompressed(heapBase, fc);
                    if (cidAt(fn) != 7) {
                        continue;
                    }
                    String nm = readDartString(heapBase, readU32(fn + 0x18));
                    if (nm != null && samples.size() < 16) {
                        samples.add(nm);
                    }
                    if (nm != null && nm.contains(want)) {
                        step("Heap 找到 Closure name=%s obj=0x%x tagged=0x%x", nm, obj, obj + 1);
                        return obj + 1;
                    }
                } catch (Throwable ignored) {
                    // 非对象对齐位置，继续。
                }
            }
        }
        step("Heap Closure 扫描结束 candidates=%d samples=%s", nClosure, samples);
        return 0;
    }

    private Number callApi(String name, Object... args) {
        long fn = flutterBase() + offsets.api(name);
        return flutterModule.callFunction(faee.raw(), fn - flutterModule.base, args);
    }

    private long handleApi(String name, Object... args) {
        Number n = callApi(name, args);
        return n == null ? 0L : n.longValue();
    }

    private boolean isError(long handle) {
        Number n = callApi("Dart_IsError", handle);
        return n != null && n.intValue() != 0;
    }

    private String errorText(long handle) {
        Number p = callApi("Dart_GetError", handle);
        long addr = p == null ? 0 : p.longValue();
        if (addr == 0) {
            return "(null)";
        }
        try {
            return readCString(addr);
        } catch (Throwable t) {
            return "(无法读取错误串 " + t.getClass().getSimpleName() + ")";
        }
    }

    /**
     * 复刻 faee_host.c patch_bss()：Dart_Initialize 后把 3 个 DLRT 槽写成官方函数地址。
     * 槽地址从 VM/ISO snapshot instructions 的 stream header 读取，不写死 App 地址。
     */
    public void patchDlrtSlots() {
        if (!initialized) {
            throw new IllegalStateException("必须先通过关卡 A：Dart_Initialize 返回 NULL");
        }
        if (ablationSkip("dlrt")) {
            ledger.memoryPatch("dlrt_slots_ablation", "N1消融: 跳过", false);
            step("N1消融: 跳过 patchDlrtSlots（快照 BSS 槽保持原值）");
            return;
        }
        long[] slots = offsets.dlrtSlots();
        String[] tags = {"_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions"};
        String[] names = {"VM", "ISO"};
        for (int i = 0; i < tags.length; i++) {
            if (i == 0 && ablationSkip("vmslots")) {
                ledger.memoryPatch("dlrt_slots_VM", "N1消融: 跳过 VM 槽", false);
                step("N1消融: 跳过 VM 快照 DLRT 槽");
                continue;
            }
            if (i == 1 && ablationSkip("isoslots")) {
                ledger.memoryPatch("dlrt_slots_ISO", "N1消融: 跳过 ISO 槽", false);
                step("N1消融: 跳过 ISO 快照 DLRT 槽");
                continue;
            }
            long img = appBase() + offsets.snapshot(tags[i]);
            long sec = img + 0x40;
            long bssOff = readU64(sec + 0x10);
            long bss = img + bssOff;
            StringBuilder old = new StringBuilder();
            for (int j = 0; j < slots.length; j++) {
                long target = flutterBase() + slots[j];
                if (j > 0) {
                    old.append(' ');
                }
                old.append(String.format("0x%x->0x%x", readU64(bss + j * 8L), target));
                writeLong(bss + j * 8L, target);
            }
            ledger.memoryPatch("dlrt_slots_" + names[i], bss + ": " + old, false);
            step("DLRT %s bss @0x%x: %s", names[i], bss, old);
        }
    }

    /** 复刻 faee_host.c 的 isolate 建立顺序；返回 null 表示成功。 */
    public String prepareIsolate() {
        if (!initialized) {
            return "Dart_Initialize 未通过，禁止创建 isolate";
        }
        if (isolate != 0) {
            return null;
        }
        try {
            ensureScratch();
            patchDlrtSlots();

            Number cur = callApi("Dart_CurrentIsolate");
            if (cur != null && cur.longValue() != 0) {
                return "创建前 Dart_CurrentIsolate 非空: 0x" + Long.toHexString(cur.longValue());
            }
            long script = cstr("file:///main.dart");
            long name = cstr("faee-main");
            long errBuf = scratch + 0x800;
            writeLong(errBuf, 0L);
            long isoData = appBase() + offsets.snapshot("_kDartIsolateSnapshotData");
            long isoInstr = appBase() + offsets.snapshot("_kDartIsolateSnapshotInstructions");
            step("Dart_CreateIsolateGroup data=0x%x instr=0x%x", isoData, isoInstr);

            Number r = callApi("Dart_CreateIsolateGroup", script, name, isoData, isoInstr,
                    0L, 0L, 0L, errBuf);
            long iso = r == null ? 0 : r.longValue();
            if (iso == 0) {
                long ep = readU64(errBuf);
                return "CreateIsolateGroup 失败: " + (ep == 0 ? "(null)" : readCString(ep));
            }
            step("isolate=0x%x", iso);
            Number cur2 = callApi("Dart_CurrentIsolate");
            if (cur2 == null || cur2.longValue() != iso) {
                return "CreateIsolateGroup 后 current != iso";
            }

            callApi("Dart_EnterScope");
            callApi("Dart_ExitScope");
            callApi("Dart_ExitIsolate");
            Number merr = callApi("Dart_IsolateMakeRunnable", iso);
            if (merr != null && merr.longValue() != 0) {
                return "IsolateMakeRunnable: " + readCString(merr.longValue());
            }
            callApi("Dart_EnterIsolate", iso);
            Number cur3 = callApi("Dart_CurrentIsolate");
            if (cur3 == null || cur3.longValue() != iso) {
                return "runnable 后无法重入 isolate";
            }
            isolate = iso;
            ledger.memoryPatch("isolate", "Dart_CreateIsolateGroup + MakeRunnable + EnterIsolate @0x"
                    + Long.toHexString(iso), false);
            step("isolate runnable 并已重入");
            return null;
        } catch (Throwable t) {
            return "prepareIsolate 抛异常: " + t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }

    /** 从真实返回 handle 解码 cid / ToString / 0x20 字节原始对象；失败字段留空。 */
    private void decodeResult(InvokeResult res, long result) {
        try {
            long raw = readU64(result);
            if ((raw & 1L) != 0) {
                long obj = raw - 1L;
                res.cid = cidAt(obj);
                res.rawObjHex = hex(faee.backend().mem_read(obj, 0x20));
            }
            long ts = handleApi("Dart_ToString", result);
            if (!isError(ts)) {
                long lenPtr = scratch + 0x900;
                writeLong(lenPtr, 0L);
                handleApi("Dart_StringToCString", ts, lenPtr);
                long cs = readU64(lenPtr);
                if (cs != 0) {
                    res.toString = readCString(cs);
                }
            }
            step("函数级结果 cid=%d toString=%s", res.cid, res.toString);
        } catch (Throwable t) {
            res.error = "decodeResult: " + t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }

    /**
     * 用堆中真实 Closure 调用零参数叶子函数（Dart_InvokeClosure）。
     * 与 invokeTopLevel 互补：闭包不是顶层方法，Dart_Invoke 会报 NoSuchMethodError。
     */
    public InvokeResult invokeClosure(String nameSubstr) {
        InvokeResult res = new InvokeResult();
        res.libraryUrl = "(heap closure)";
        res.functionName = nameSubstr;
        String prep = prepareIsolate();
        if (prep != null) {
            res.error = prep;
            return res;
        }
        callApi("Dart_EnterScope");
        try {
            long tagged = findClosureInHeap(nameSubstr);
            if (tagged == 0) {
                tagged = findClosureTagged(nameSubstr);
            }
            if (tagged == 0) {
                res.error = "堆中找不到名字含 " + nameSubstr + " 的 Closure";
                return res;
            }
            long slot = scratch + 0xA00;
            writeLong(slot, tagged);
            step("Dart_InvokeClosure slot=0x%x tagged=0x%x", slot, tagged);
            long result = handleApi("Dart_InvokeClosure", slot, 0, 0L);
            res.returned = true;
            res.handle = result;
            if (isError(result)) {
                res.error = "InvokeClosure: " + errorText(result);
                return res;
            }
            decodeResult(res, result);
        } catch (Throwable t) {
            res.error = "invokeClosure 抛异常: " + t.getClass().getSimpleName() + ": " + t.getMessage();
        } finally {
            callApi("Dart_ExitScope");
        }
        return res;
    }

    /**
     * 用堆中真实 Closure 调用带自定义参数的函数。
     * Number → Dart_NewInteger；String → Dart_NewStringFromCString。
     * 参数 handle 在 Dart_EnterScope/ExitScope 内构造，符合 Dart API 生命周期。
     *
     * 纪律：不伪造 handle、不伪造返回值；任何构造/调用失败都如实记入 InvokeResult.error。
     */
    public InvokeResult invokeClosureWithArgs(String nameSubstr, Object... args) {
        InvokeResult res = new InvokeResult();
        res.libraryUrl = "(heap closure,args)";
        res.functionName = nameSubstr;
        String prep = prepareIsolate();
        if (prep != null) {
            res.error = prep;
            return res;
        }
        callApi("Dart_EnterScope");
        try {
            long tagged = findClosureInHeap(nameSubstr);
            if (tagged == 0) {
                tagged = findClosureTagged(nameSubstr);
            }
            if (tagged == 0) {
                res.error = "堆中找不到名字含 " + nameSubstr + " 的 Closure";
                return res;
            }
            long base = ensureScratch();
            long argArray = base + 0xB00;
            for (int i = 0; i < args.length; i++) {
                Object a = args[i];
                long h;
                if (a instanceof Number) {
                    h = handleApi("Dart_NewInteger", ((Number) a).longValue());
                } else if (a instanceof String) {
                    h = handleApi("Dart_NewStringFromCString", cstr((String) a));
                } else {
                    res.error = "不支持的参数类型 #" + i + ": "
                            + (a == null ? "null" : a.getClass().getName());
                    return res;
                }
                if (isError(h)) {
                    res.error = "构造参数 #" + i + " 失败: " + errorText(h);
                    return res;
                }
                writeLong(argArray + 8L * i, h);
            }
            long slot = base + 0xA00;
            writeLong(slot, tagged);
            step("Dart_InvokeClosure(%s) argc=%d closure=0x%x args@0x%x",
                    nameSubstr, args.length, tagged, argArray);
            long result = handleApi("Dart_InvokeClosure", slot, (long) args.length, argArray);
            res.returned = true;
            res.handle = result;
            if (isError(result)) {
                res.error = "InvokeClosure: " + errorText(result);
                return res;
            }
            decodeResult(res, result);
        } catch (Throwable t) {
            res.error = "invokeClosureWithArgs 抛异常: "
                    + t.getClass().getSimpleName() + ": " + t.getMessage();
        } finally {
            callApi("Dart_ExitScope");
        }
        return res;
    }

    /** 诊断：打印 root library URL，并逐个试查候选库 URL；不修改执行语义。 */
    public String probeLibraries(String[] urls) {
        StringBuilder out = new StringBuilder();
        String prep = prepareIsolate();
        if (prep != null) {
            return "prepareIsolate: " + prep;
        }
        callApi("Dart_EnterScope");
        try {
            long root = handleApi("Dart_RootLibrary");
            if (!isError(root)) {
                long urlHandle = handleApi("Dart_LibraryUrl", root);
                if (!isError(urlHandle)) {
                    long lenPtr = scratch + 0x980;
                    writeLong(lenPtr, 0L);
                    handleApi("Dart_StringToCString", urlHandle, lenPtr);
                    long cs = readU64(lenPtr);
                    out.append("root=").append(cs == 0 ? "(null)" : readCString(cs)).append('\n');
                }
            }
            for (String u : urls) {
                long h = handleApi("Dart_NewStringFromCString", cstr(u));
                long lib = handleApi("Dart_LookupLibrary", h);
                out.append(isError(lib) ? "MISS " : "FOUND ").append(u)
                        .append(isError(lib) ? " (" + errorText(lib) + ")" : "").append('\n');
            }
        } finally {
            callApi("Dart_ExitScope");
        }
        return out.toString();
    }

    /** 顶层函数调用结果；所有字段来自真实执行，不伪造。 */
    /**
     * ChangelogEntry 字段级解码（只读，复刻 faee_host.c E13.2 + 真机 truth_feat.json）。
     * 压缩指针按 null sentinel 的 heapBase 解引用；不构造 handle、不改对象。
     */
    public static final class ChangelogFields {
        public int categoryCid = -1;
        public int categoryValue = -1;
        public int scopesCid = -1;
        public int scopesLength = -1;
        public int breakingCid = -1;
        public int breakingValue = -1;
        public int textCid = -1;
        public String text;
        public java.util.List<String> scopesItems = new java.util.ArrayList<>();

        @Override
        public String toString() {
            return String.format("ChangelogEntry{category=cid%d/v%d, scopes=cid%d/len%d/%s, "
                            + "breaking=cid%d/v%d, text=cid%d/%s}",
                    categoryCid, categoryValue, scopesCid, scopesLength, scopesItems,
                    breakingCid, breakingValue, textCid, text);
        }
    }

    /** 只读解码 ChangelogEntry 对象；失败字段留 -1/null，不抛异常、不伪造。 */
    public ChangelogFields decodeChangelogEntry(InvokeResult res) {
        ChangelogFields f = new ChangelogFields();
        if (res == null || res.rawObjHex == null || res.cid <= 0) {
            return f;
        }
        // 从 handle 槽重新取对象基址（decodeResult 已校验 tagged；这里独立重取以便字段解码）。
        return decodeChangelogEntryAt(readU64(res.handle));
    }

    /**
     * 按 tagged 对象指针解码 ChangelogEntry，不经过任何 handle / Dart API。
     * 供 Q3' 脱离 Dart API 直接回放后校验返回 X0 指向的业务对象（同一套字段解码逻辑）。
     * 失败字段留 -1/null，不抛异常、不伪造。
     */
    public ChangelogFields decodeChangelogEntryAt(long taggedObj) {
        ChangelogFields f = new ChangelogFields();
        try {
            long heapBase = heapBase();
            long obj = taggedObj - 1L;

            int cat = readU32(obj + 0x08);
            int scp = readU32(obj + 0x0c);
            int brk = readU32(obj + 0x10);
            int txt = readU32(obj + 0x14);

            long cu = derefCompressed(heapBase, cat);
            f.categoryCid = cidAt(cu);
            // E13.2 工程修正（E14.1 C7）：category index 是 +0x08 的 int32 原始值，
            // 不是 SmI<<1（+0x04 恒为 0；用"第一个偶数槽"会把 other=4 误读成 0）。
            f.categoryValue = readU32(cu + 0x08);

            long su = derefCompressed(heapBase, scp);
            f.scopesCid = cidAt(su);
            f.scopesLength = (int) (readU32(su + 0x0c) >> 1);
            // GrowableObjectArray: data@+0x10 → Array，elements@+0x10；按 length 截断裂余 null 槽。
            if (f.scopesLength > 0 && f.scopesLength < 16) {
                long dau = derefCompressed(heapBase, readU32(su + 0x10));
                for (int k = 0; k < f.scopesLength; k++) {
                    f.scopesItems.add(readDartString(heapBase, readU32(dau + 0x10 + 4L * k)));
                }
            }

            long bu = derefCompressed(heapBase, brk);
            f.breakingCid = cidAt(bu);
            f.breakingValue = faee.backend().mem_read(bu + 0x08, 1)[0] & 0xff;

            f.textCid = cidAt(derefCompressed(heapBase, txt));
            f.text = readDartString(heapBase, txt);
        } catch (Throwable t) {
            step("ChangelogEntry 字段解码失败: " + t.getClass().getSimpleName() + ": " + t.getMessage());
        }
        return f;
    }

    public static final class InvokeResult {
        public String libraryUrl;
        public String functionName;
        public boolean returned;
        public String error;
        public long handle;
        public int cid = -1;
        public String toString;
        public String rawObjHex;

        @Override
        public String toString() {
            return String.format("invoke %s::%s returned=%s cid=%d toString=%s error=%s raw=[%s]",
                    libraryUrl, functionName, returned, cid, toString, error, rawObjHex);
        }
    }

    /**
     * 在独立 VM 内用官方 Dart API 调用零参数顶层函数：
     * Dart_LookupLibrary → Dart_NewStringFromCString → Dart_Invoke → Dart_ToString。
     * 返回对象的 cid 从 handle 槽的真实 tagged pointer 解码。
     */
    public InvokeResult invokeTopLevel(String libraryUrl, String functionName) {
        return invokeTopLevelWithArgs(libraryUrl, functionName);
    }

    /**
     * 带参数的顶层调用：Dart_LookupLibrary → Dart_NewStringFromCString →
     * Dart_Invoke(lib, fn, argc, argv) → Dart_ToString。
     *
     * 3.13+ 的 AOT 快照改为合并格式，堆里不再保留可扫描的业务 Closure；
     * 但 Dart_Invoke 仍能按 library::function 找到真实顶层函数并带参调用。
     * 这是 3.13+ 走顶层路径（而非堆 Closure 扫描）的函数级能力补全。
     * 参数只支持 Number / String；构造与返回值全部来自真实 Dart API，不伪造。
     */
    public InvokeResult invokeTopLevelWithArgs(String libraryUrl, String functionName, Object... args) {
        InvokeResult res = new InvokeResult();
        res.libraryUrl = libraryUrl;
        res.functionName = functionName;
        String prep = prepareIsolate();
        if (prep != null) {
            res.error = prep;
            return res;
        }
        try {
            callApi("Dart_EnterScope");
            try {
                long urlPtr = cstr(libraryUrl);
                long urlHandle = handleApi("Dart_NewStringFromCString", urlPtr);
                if (urlHandle == 0 || isError(urlHandle)) {
                    res.error = "NewStringFromCString(url): " + (urlHandle == 0 ? "返回 0" : errorText(urlHandle));
                    return res;
                }
                long lib = handleApi("Dart_LookupLibrary", urlHandle);
                step("url cstr=0x%x handle=0x%x lib=0x%x libRaw=0x%x",
                        urlPtr, urlHandle, lib, lib == 0 ? 0 : readU64(lib));
                if (isError(lib)) {
                    res.error = "LookupLibrary: " + errorText(lib);
                    return res;
                }
                long fnPtr = cstr(functionName);
                long fn = handleApi("Dart_NewStringFromCString", fnPtr);
                Number isStr = callApi("Dart_IsString", fn);
                step("fn cstr=0x%x fn=0x%x fnRaw=0x%x isString=%s", fnPtr, fn,
                        fn == 0 ? 0 : readU64(fn), isStr == null ? "null" : isStr.toString());
                if (fn == 0 || isError(fn)) {
                    res.error = "NewStringFromCString: " + (fn == 0 ? "返回 0" : errorText(fn));
                    return res;
                }
                if (isStr == null || isStr.intValue() == 0) {
                    res.error = "NewStringFromCString 返回值不是 String";
                    return res;
                }
                // 构造参数 handle 数组（与 invokeClosureWithArgs 同语义，真实 Dart API）
                long argArray = 0;
                if (args.length > 0) {
                    argArray = ensureScratch() + 0xD00;
                    for (int i = 0; i < args.length; i++) {
                        Object a = args[i];
                        long h;
                        if (a instanceof Number) {
                            h = handleApi("Dart_NewInteger", ((Number) a).longValue());
                        } else if (a instanceof String) {
                            h = handleApi("Dart_NewStringFromCString", cstr((String) a));
                        } else {
                            res.error = "不支持的参数类型 #" + i + ": "
                                    + (a == null ? "null" : a.getClass().getName());
                            return res;
                        }
                        if (isError(h)) {
                            res.error = "构造参数 #" + i + " 失败: " + errorText(h);
                            return res;
                        }
                        writeLong(argArray + 8L * i, h);
                    }
                }
                step("Dart_Invoke %s::%s lib=0x%x fn=0x%x argc=%d",
                        libraryUrl, functionName, lib, fn, args.length);
                long result = args.length > 0
                        ? handleApi("Dart_Invoke", lib, fn, (long) args.length, argArray)
                        : handleApi("Dart_Invoke", lib, fn, 0, 0L);
                res.returned = true;
                res.handle = result;
                if (isError(result)) {
                    res.error = "Invoke: " + errorText(result);
                    return res;
                }
                decodeResult(res, result);
            } finally {
                callApi("Dart_ExitScope");
            }
        } catch (Throwable t) {
            res.error = "invokeTopLevel 抛异常: " + t.getClass().getSimpleName() + ": " + t.getMessage();
            step("%s", res.error);
        }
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
        /** U11 补环境：Unidbg 0.9.9 prctl 缺失的 PR_GET_NAME(16) 次数。 */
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
