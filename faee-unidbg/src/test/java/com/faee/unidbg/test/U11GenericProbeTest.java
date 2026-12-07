package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.faee.unidbg.vm.DartVmRuntime;
import com.faee.unidbg.vm.VmOffsets;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.Assert.*;

/** 通用诊断：关卡 A 后探测快照里存在的 library，以及 Dart_RootLibrary 的 URL。 */
public class U11GenericProbeTest {
    private static final String NAME = System.getProperty("faee.gate.name", "generic");
    private static final Path VM_JSON = Paths.get(System.getProperty("faee.gate.vm"));
    private static final Path FLUTTER = Paths.get(System.getProperty("faee.gate.flutter"));
    private static final Path LIBAPP = Paths.get(System.getProperty("faee.gate.app"));

    @Test
    public void probeLibraries() throws Exception {
        assertTrue("vm.json 不存在", Files.exists(VM_JSON));
        assertTrue("flutter 不存在", Files.exists(FLUTTER));
        assertTrue("app 不存在", Files.exists(LIBAPP));
        VmOffsets off = VmOffsets.load(VM_JSON);
        try (FaeeEmulator faee = new FaeeEmulator("com.faee.probe." + NAME, true)) {
            DartVmRuntime rt = new DartVmRuntime(faee, off, FLUTTER, LIBAPP, true, false);
            rt.verifyBinaries();
            rt.loadLibraries();
            assertTrue(rt.verifyInitFingerprint());
            rt.patchFlags();
            DartVmRuntime.GateAResult gate = rt.callDartInitialize(2_000_000);
            System.out.printf("[probe-%s] 关卡A passed=%s%n", NAME, gate.passed);
            assertTrue(gate.passed);

            String out = rt.probeLibraries(new String[]{
                    "dart:core", "dart:math", "dart:_compact_hash",
                    "dart:collection", "dart:typed_data", "dart:async",
                    "file:///main.dart"
            });
            System.out.printf("[probe-%s] 库探测:\n%s%n", NAME, out);
        }
    }
}
