package com.faee.unidbg;

import com.faee.unidbg.dart.call.DartArgumentMarshaller;
import com.faee.unidbg.dart.execution.DartExecutionContext;
import com.faee.unidbg.dart.function.FunctionDescriptor;
import com.faee.unidbg.dart.function.FunctionRepository;
import com.faee.unidbg.debug.Breakpoint;
import com.faee.unidbg.debug.BreakpointManager;
import com.faee.unidbg.debug.FaeeDebugger;
import com.faee.unidbg.debug.FaeeDebugger.RunOutcome;
import com.faee.unidbg.debug.MemoryViewer;
import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.snapshot.ElfSegmentMapper;
import com.faee.unidbg.snapshot.SnapshotManifest;
import com.faee.unidbg.snapshot.SnapshotMemoryMapper;
import com.faee.unidbg.snapshot.SnapshotReader;
import com.faee.unidbg.snapshot.SnapshotValidator;
import com.github.unidbg.arm.backend.Backend;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * FAEE 断点调试示例（对标 unidbg 的 debugger 用法）。
 *
 * 用法：
 *   mvn -q compile exec:java \
 *     -Dexec.mainClass=com.faee.unidbg.DebugDemo \
 *     -Dexec.args="<快照目录> <libapp.so> <函数描述.json> [函数名] [入参整数]"
 *
 * demo 资产：functions/ddg.json + unicorn_poc/e26_out 快照 + billd 的 libapp.so。
 * 换成你自己的函数：提供同样格式的 JSON（entry_vaddr / inner_vaddr / calling_convention）
 * 和对应的真机快照，即可用同一套断点/单步/内存查看流程。
 *
 * 纪律：断点没命中、寄存器不对都如实打印；不伪造执行结果。
 */
public final class DebugDemo {

    private DebugDemo() {
    }

    public static void main(String[] args) {
        if (args.length < 3) {
            System.err.println("用法: DebugDemo <快照目录> <libapp.so> <函数描述.json> [函数名] [入参整数]");
            System.err.println("示例: DebugDemo ../unicorn_poc/e26_out ../analysis/billd/lib/arm64-v8a/libapp.so functions/ddg.json ddg 65");
            System.exit(2);
        }

        Path snapDir = Paths.get(args[0]);
        Path libapp = Paths.get(args[1]);
        Path fnJson = Paths.get(args[2]);
        String fnName = args.length > 3 ? args[3] : "ddg";
        long value = args.length > 4 ? Long.parseLong(args[4]) : 65L;

        for (Path p : new Path[]{snapDir, libapp, fnJson}) {
            if (!Files.exists(p)) {
                System.err.println("路径不存在: " + p.toAbsolutePath());
                System.exit(2);
            }
        }

        int exit = 1;
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.demo.debug")) {
            Backend backend = faee.backend();
            SnapshotManifest mf = SnapshotReader.read(snapDir);
            SnapshotValidator.require(SnapshotValidator.validate(mf));

            SnapshotMemoryMapper mapper = new SnapshotMemoryMapper(backend);
            for (long[] seg : ElfSegmentMapper.mapLoadSegments(backend, libapp, mf.biasApp)) {
                mapper.recordExternal("libapp", seg[0], seg[1]);
            }
            mapper.restoreSnapshot(mf);
            mapper.mapZeroed("stack", (SnapshotReader.STACK & ~0xFFFL) - 0x10000L,
                    SnapshotReader.PARK, SnapshotReader.RW);
            mapper.mapZeroed("park", SnapshotReader.PARK, SnapshotReader.PARK + 0x1000,
                    UnicornConst.UC_PROT_ALL);

            DartExecutionContext ctx = new DartExecutionContext(
                    faee, mf, mapper, mf.biasApp, SnapshotReader.PARK, SnapshotReader.STACK);
            backend.mem_write(mf.thrBase + 0x48, DartArgumentMarshaller.longBytes(0));

            FunctionRepository repo = new FunctionRepository();
            repo.load(fnJson);
            FunctionDescriptor fn = repo.get(fnName);
            if (fn == null) {
                System.err.println("[faee-debug] 函数描述里没有 " + fnName);
                System.exit(2);
            }
            long entry = mf.biasApp + fn.entryVaddr;
            long inner = fn.innerVaddr >= 0 ? mf.biasApp + fn.innerVaddr : -1;

            // 按 smi-stack-arg0 约定摆调用现场（与 DartFunctionInvoker 一致）
            DartArgumentMarshaller.marshalSmiStackArg0(backend, ctx.dartSp, value);
            for (int i = 0; i <= 30; i++) {
                if (i == 15) {
                    continue;
                }
                if (i == 26) {
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X26, mf.thrBase);
                    continue;
                }
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0 + i, 0xA000 + i);
            }
            backend.reg_write(Arm64Const.UC_ARM64_REG_X30, ctx.park);
            backend.reg_write(Arm64Const.UC_ARM64_REG_PC, entry);

            System.out.printf("[faee-debug] fn=%s entry=0x%x inner=0x%x arg=%d%n",
                    fnName, entry, inner, value);

            BreakpointManager bps = new BreakpointManager();
            Breakpoint bp = bps.add(entry, fnName + " entry");
            if (inner > 0) {
                bps.add(inner, fnName + " inner");
            }
            FaeeDebugger dbg = new FaeeDebugger(backend, bps, addr ->
                    addr >= entry && addr < entry + 0x40
                            ? fnName + "+0x" + Long.toHexString(addr - entry) : "");
            dbg.park(ctx.park).attach();

            RunOutcome hit = dbg.run(entry, ctx.park);
            System.out.println("[faee-debug] 断点命中: " + hit);
            System.out.println("[faee-debug] 寄存器: " + dbg.formatRegisters());

            MemoryViewer viewer = new MemoryViewer(backend);
            System.out.println("[faee-debug] 入口内存: " + viewer.hexdump(entry, 32));

            if (hit.state != FaeeDebugger.State.PAUSED) {
                System.err.println("[faee-debug] 断点未命中，如实报告，不伪造调试结果");
            } else {
                RunOutcome stepped = dbg.stepInto();
                System.out.println("[faee-debug] 单步: " + stepped);
                RunOutcome done = dbg.resume();
                System.out.println("[faee-debug] 继续到返回: " + done);
                if (bp.hitCount > 0) {
                    exit = 0;
                }
            }
            dbg.detach();
            System.out.println("[faee-debug] 断点 " + bp.label + " 命中 " + bp.hitCount + " 次");
        } catch (Throwable t) {
            System.err.println("[faee-debug] 异常: " + t);
            t.printStackTrace(System.err);
        }
        System.exit(exit);
    }
}
