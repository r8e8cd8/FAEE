package com.faee.unidbg.test;

import com.faee.unidbg.dart.execution.DartExecutionContext;
import com.faee.unidbg.dart.execution.DartFunctionInvoker;
import com.faee.unidbg.dart.function.FunctionAddressResolver;
import com.faee.unidbg.dart.function.FunctionRepository;
import com.faee.unidbg.disasm.Disassembly;
import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.snapshot.ElfSegmentMapper;
import com.faee.unidbg.snapshot.SnapshotManifest;
import com.faee.unidbg.snapshot.SnapshotMemoryMapper;
import com.faee.unidbg.snapshot.SnapshotReader;
import com.faee.unidbg.snapshot.SnapshotValidator;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 测试共用的环境：U3 的真机快照 + 按真机基址映射的 libapp.so + 调试器。
 * 所有路径相对 faee-unidbg 目录（Maven 测试的工作目录）。
 */
final class SnapshotEnv implements AutoCloseable {
    static final Path SNAP = Paths.get(System.getProperty("faee.snap.dir", "../unicorn_poc/e26_out"));
    static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.libapp", "../analysis/billd/lib/arm64-v8a/libapp.so"));
    static final Path FAEE_TARGET = Paths.get(System.getProperty(
            "faee.faee.target", "../flutter-aot-inspector/target_function.json"));
    static final Path DDG_JSON = Paths.get("functions/ddg.json");

    /** 调试用的一页可执行内存（不与栈/落点重叠）。 */
    static final long SCRATCH = 0x10030000L;
    static final long SCRATCH_END = 0x10040000L;

    final FaeeEmulator faee;
    final SnapshotManifest mf;
    final SnapshotMemoryMapper mapper;
    final DartExecutionContext ctx;
    final DartFunctionInvoker invoker;
    final FunctionRepository repo = new FunctionRepository();
    final FunctionAddressResolver resolver;
    final Disassembly disasm;

    private SnapshotEnv(String process) throws IOException {
        mf = SnapshotReader.read(SNAP);
        SnapshotValidator.require(SnapshotValidator.validate(mf));
        faee = new FaeeEmulator(process);
        mapper = new SnapshotMemoryMapper(faee.backend());
        for (long[] seg : ElfSegmentMapper.mapLoadSegments(faee.backend(), LIBAPP, mf.biasApp)) {
            mapper.recordExternal("libapp", seg[0], seg[1]);
        }
        mapper.restoreSnapshot(mf);
        mapper.mapZeroed("stack", (SnapshotReader.STACK & ~0xFFFL) - 0x10000L, SnapshotReader.PARK,
                SnapshotReader.RW);
        // 落点页必须可执行：Unicorn2 在到达 until 地址前会先对它取指
        mapper.mapZeroed("park", SnapshotReader.PARK, SnapshotReader.PARK + 0x1000,
                unicorn.UnicornConst.UC_PROT_ALL);
        mapper.mapZeroed("scratch", SCRATCH, SCRATCH_END, unicorn.UnicornConst.UC_PROT_ALL);
        ctx = new DartExecutionContext(faee, mf, mapper, mf.biasApp, SnapshotReader.PARK, SnapshotReader.STACK);
        invoker = new DartFunctionInvoker(ctx);
        resolver = new FunctionAddressResolver(ctx.moduleBase, repo);
        disasm = new Disassembly(faee.raw());
    }

    static SnapshotEnv create(String process) throws IOException {
        return new SnapshotEnv(process);
    }

    void loadDdg() throws IOException {
        repo.load(DDG_JSON);
    }

    /** 对象图索引：地址 -> 尺寸（Dart 对象解码器需要）。 */
    Map<Long, Integer> objectSizes() {
        Map<Long, Integer> sizes = new HashMap<>();
        for (SnapshotManifest.ObjectRecord r : mf.objects) {
            sizes.put(r.addr, r.size);
        }
        return sizes;
    }

    /** 从函数入口线性扫描，找到第一条直接调用到 target 的 BL 指令地址；找不到返回 -1。 */
    long findCallSite(long entry, long target, int maxInsns) {
        List<Disassembly.Insn> insns = disasm.range(entry, maxInsns);
        for (Disassembly.Insn i : insns) {
            if (i.isCall() && i.target == target) {
                return i.addr;
            }
        }
        return -1;
    }

    @Override
    public void close() throws Exception {
        faee.close();
    }
}
