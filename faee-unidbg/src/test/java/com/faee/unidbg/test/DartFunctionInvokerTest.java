package com.faee.unidbg.test;

import com.faee.unidbg.dart.execution.DartExecutionContext;
import com.faee.unidbg.dart.execution.DartExecutionResult;
import com.faee.unidbg.dart.execution.DartFunctionInvoker;
import com.faee.unidbg.dart.function.FunctionDescriptor;
import com.faee.unidbg.dart.function.FunctionRepository;
import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.snapshot.ElfSegmentMapper;
import com.faee.unidbg.snapshot.SnapshotManifest;
import com.faee.unidbg.snapshot.SnapshotMemoryMapper;
import com.faee.unidbg.snapshot.SnapshotReader;
import com.faee.unidbg.snapshot.SnapshotValidator;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * U4 步骤 12/14 验收测试：真实 Dart 业务函数 ddg 在 Unidbg 中独立执行，
 * 与真机 e9invoke 的 18 组 truth 逐值对照（不依赖原 App 进程）。
 */
public class DartFunctionInvokerTest {

    private static final Path SNAP = Paths.get(System.getProperty("faee.snap.dir", "../unicorn_poc/e26_out"));
    private static final Path LIBAPP = Paths.get(System.getProperty(
            "faee.libapp", "../analysis/billd/lib/arm64-v8a/libapp.so"));
    private static final Path DDG_JSON = Paths.get("functions/ddg.json");

    private FaeeEmulator faee;
    private SnapshotManifest mf;
    private SnapshotMemoryMapper mapper;
    private DartExecutionContext ctx;
    private DartFunctionInvoker invoker;
    private FunctionDescriptor ddg;

    @Before
    public void setUp() throws Exception {
        mf = SnapshotReader.read(SNAP);
        SnapshotValidator.require(SnapshotValidator.validate(mf));

        faee = new FaeeEmulator("com.faee.unidbg.invoke");
        mapper = new SnapshotMemoryMapper(faee.backend());
        for (long[] seg : ElfSegmentMapper.mapLoadSegments(faee.backend(), LIBAPP, mf.biasApp)) {
            mapper.recordExternal("libapp", seg[0], seg[1]);
        }
        mapper.restoreSnapshot(mf);
        mapper.mapZeroed("stack", (SnapshotReader.STACK & ~0xFFFL) - 0x10000L, SnapshotReader.PARK,
                SnapshotReader.RW);
        mapper.mapZeroed("park", SnapshotReader.PARK, SnapshotReader.PARK + 0x1000, unicorn.UnicornConst.UC_PROT_ALL);

        ctx = new DartExecutionContext(faee, mf, mapper, mf.biasApp,
                SnapshotReader.PARK, SnapshotReader.STACK);
        invoker = new DartFunctionInvoker(ctx);

        FunctionRepository repo = new FunctionRepository();
        repo.load(DDG_JSON);
        ddg = repo.get("ddg");
    }

    @After
    public void tearDown() throws Exception {
        if (faee != null) {
            faee.close();
        }
    }

    /** 无限循环防线：maxInsns 用尽必须干净失败，而不是挂死。 */
    @Test
    public void testInstructionLimitProtection() {
        // 用 0 条指令上限执行 → 必然不落地停靠页
        DartExecutionResult r = invoker.invoke(ddg, 65, 0);
        assertTrue("指令数上限必须阻止执行完成", !r.reachedPark);
    }

    /** 入口不在已映射内存 → 明确报错，而不是读出垃圾。 */
    @Test
    public void testInvalidEntryRejected() {
        FunctionDescriptor bad = new FunctionDescriptor();
        bad.name = "bad"; bad.module = "libapp.so"; bad.entryVaddr = 0x7FFFFFFFL;
        bad.paramCount = 1; bad.callingConvention = "smi-stack-arg0";
        try {
            invoker.invoke(bad, 1);
            throw new AssertionError("无效入口必须被拒绝");
        } catch (com.faee.unidbg.dart.execution.DartExecutionException expected) {
            // 通过
        }
    }

    /** 未经验证的调用约定必须被拒绝（防止按 C 约定臆测）。 */
    @Test
    public void testUnverifiedCallingConventionRejected() {
        FunctionDescriptor bad = new FunctionDescriptor();
        bad.name = "bad2"; bad.module = "libapp.so"; bad.entryVaddr = ddg.entryVaddr;
        bad.paramCount = 1; bad.callingConvention = "c-abi-guess";
        try {
            invoker.invoke(bad, 1);
            throw new AssertionError("未经验证的调用约定必须被拒绝");
        } catch (IllegalArgumentException expected) {
            // 通过
        }
    }

    /** 步骤 14 核心：ddg 独立执行，18 组真机 truth 逐值一致。 */
    @Test
    public void testDdgMatchesDeviceTruth() {
        invoker.patchThrStackLimit();
        assertEquals(1, ctx.patches.size());   // 补丁必须透明记录

        int passed = 0;
        StringBuilder line = new StringBuilder();
        for (long[] t : ddg.truth) {
            DartExecutionResult r = invoker.invoke(ddg, t[0]);
            boolean ok = r.ok && r.returnValue == t[1];
            passed += ok ? 1 : 0;
            line.append(String.format("  ddg(%d) -> %d (want %d) %s%n", t[0], r.returnValue, t[1],
                    ok ? "ok" : "FAIL " + r));
        }
        System.out.println("[u4] ddg vs device truth: " + passed + "/" + ddg.truth.size());
        System.out.println(line);
        assertEquals("18 组真机 truth 必须全部一致", ddg.truth.size(), passed);
        // 外部调用必须为零：纯整数函数不应触达任何未实现的 runtime entry
        DartExecutionResult last = invoker.invoke(ddg, 65);
        assertEquals(0, last.externalCalls.size());
    }
}
