package com.faee.unidbg;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * FAEE 按名调用示例（对标 unidbg 的 loadLibrary + findSymbol + invoke）。
 *
 * 用法：
 *   mvn -q compile exec:java \
 *     -Dexec.mainClass=com.faee.unidbg.FaeeDemo \
 *     -Dexec.args="<vm.json> <libflutter.so> <libapp.so> <函数名> [参数...]"
 *
 * 参数解析：纯整数按 Dart_NewInteger 传，其余按 Dart_NewStringFromCString 传。
 * 纪律：关卡 A 不过就不调函数；找不到 Closure / Invoke 报错都原样打印，退出码非零，不包装成功。
 */
public final class FaeeDemo {

    private FaeeDemo() {
    }

    public static void main(String[] args) {
        if (args.length < 4) {
            System.err.println("用法: FaeeDemo <vm.json> <libflutter.so> <libapp.so> <函数名> [参数...]");
            System.err.println("示例: FaeeDemo profiles/myapp.vm.json libflutter.so libapp.so identityHashCode 3");
            System.exit(2);
        }

        Path vmJson = Paths.get(args[0]);
        Path flutter = Paths.get(args[1]);
        Path libapp = Paths.get(args[2]);
        String functionName = args[3];
        Object[] callArgs = new Object[args.length - 4];
        for (int i = 4; i < args.length; i++) {
            callArgs[i - 4] = parseArg(args[i]);
        }

        for (Path p : new Path[]{vmJson, flutter, libapp}) {
            if (!Files.isRegularFile(p)) {
                System.err.println("文件不存在: " + p.toAbsolutePath());
                System.exit(2);
            }
        }

        System.out.printf("[faee-demo] vm=%s flutter=%s libapp=%s function=%s argc=%d%n",
                vmJson, flutter, libapp, functionName, callArgs.length);

        int exit = 1;
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.demo.invoke", true)) {
            VmOffsets off = VmOffsets.load(vmJson);
            DartVmRuntime rt = new DartVmRuntime(faee, off, flutter, libapp, true, false);

            rt.verifyBinaries();
            rt.loadLibraries();
            if (!rt.verifyInitFingerprint()) {
                System.err.println("[faee-demo] 指纹不一致：SO 与 profile 不是同一构建，终止");
                System.exit(1);
            }
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.println("[faee-demo] " + gate);
            if (!gate.passed) {
                System.err.println("[faee-demo] 关卡 A 未通过，不做函数级调用");
                System.exit(1);
            }

            DartVmRuntime.InvokeResult r = rt.invokeClosureWithArgs(functionName, callArgs);
            System.out.println("[faee-demo] " + r);
            if (r.error != null) {
                System.err.println("[faee-demo] 调用失败: " + r.error);
                System.err.println("[faee-demo] 说明：函数必须在 App 快照中保留为 heap Closure；"
                        + "被 tree-shake 掉的函数无法调用，这不是 demo 的问题");
            } else {
                System.out.println("[faee-demo] INVOKE-PASS " + functionName + " -> " + r.toString);
                exit = 0;
            }
        } catch (Throwable t) {
            System.err.println("[faee-demo] 异常: " + t);
            t.printStackTrace(System.err);
        }
        System.exit(exit);
    }

    /** 纯整数走 Dart_NewInteger，其他走 Dart_NewStringFromCString。 */
    private static Object parseArg(String s) {
        try {
            return Long.valueOf(s);
        } catch (NumberFormatException ignored) {
            return s;
        }
    }
}
