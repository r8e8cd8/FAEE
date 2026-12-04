package com.faee.unidbg.test;

import com.faee.unidbg.emulator.FaeeEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.memory.Memory;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.File;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * U2 步骤 5/6 验收测试：用 Unidbg 原生 ELF loader 加载 Flutter SO。
 *
 * - libapp.so：无依赖、无重定位，直接加载
 * - libflutter.so：依赖 8 个系统库（libc/libdl/libm/libandroid/libEGL/libGLESv2/liblog/libjnigraphics）
 *
 * 验收：两个 SO 加载成功，记录基址与映射区间，代码段可读。
 * 注意：加载成功 != Dart VM 已初始化。
 */
public class FlutterSoLoadTest {

    private static final String LOCALSEND_DIR =
            System.getProperty("faee.localsend.dir", "../extract/elf");

    private FaeeEmulator faee;
    private VM vm;
    private Memory memory;

    @Before
    public void setUp() {
        faee = new FaeeEmulator("com.faee.unidbg.load");
        memory = faee.memory();
        memory.setLibraryResolver(new com.github.unidbg.linux.android.AndroidResolver(23));
        vm = faee.raw().createDalvikVM((File) null);
        vm.setVerbose(false);
    }

    @After
    public void tearDown() throws Exception {
        faee.close();
    }

    private File so(String name) {
        File f = new File(LOCALSEND_DIR, name);
        assertTrue("missing SO: " + f.getAbsolutePath(), f.exists());
        return f;
    }

    /** 步骤 5：加载 libapp.so（Dart AOT），记录基址、验证代码段可读 */
    @Test
    public void testLoadLibApp() {
        DalvikModule dm = vm.loadLibrary(so("libapp.so"), false);
        Module mod = dm.getModule();

        long base = mod.base;
        long size = mod.size;
        System.out.printf("[u2] libapp.so base=0x%x size=0x%x (0x%x - 0x%x)%n",
                base, size, base, base + size);

        assertNotNull(mod.findSymbolByName("_kDartIsolateSnapshotInstructions", false));
        assertNotNull(mod.findSymbolByName("_kDartVmSnapshotInstructions", false));

        // 代码段可读校验：读 isolate instructions 前若干字节，应为 ARM64 指令（非全 0）
        long insns = mod.findSymbolByName("_kDartIsolateSnapshotInstructions", false).getAddress();
        byte[] head = faee.backend().mem_read(insns, 16);
        boolean nonZero = false;
        for (byte b : head) {
            if (b != 0) { nonZero = true; break; }
        }
        assertTrue("code section must be readable and non-empty", nonZero);
    }

    /** 步骤 5：加载 libflutter.so（依赖 8 个系统库） */
    @Test
    public void testLoadLibFlutter() {
        DalvikModule dm = vm.loadLibrary(so("libflutter.so"), false);
        Module mod = dm.getModule();
        System.out.printf("[u2] libflutter.so base=0x%x size=0x%x (0x%x - 0x%x)%n",
                mod.base, mod.size, mod.base, mod.base + mod.size);
        assertTrue(mod.size > 0);
    }

    /** 步骤 5：两个 SO 同时加载，基址不冲突，输出映射区间清单 */
    @Test
    public void testLoadBothAndRecordLayout() {
        DalvikModule dmFlutter = vm.loadLibrary(so("libflutter.so"), false);
        Module flutter = dmFlutter.getModule();
        DalvikModule dmApp = vm.loadLibrary(so("libapp.so"), false);
        Module app = dmApp.getModule();

        System.out.printf("[u2] layout: libflutter=[0x%x,0x%x) libapp=[0x%x,0x%x)%n",
                flutter.base, flutter.base + flutter.size, app.base, app.base + app.size);
        assertTrue(flutter.base != app.base);

        // 区间不得重叠
        boolean overlap = app.base < flutter.base + flutter.size
                && flutter.base < app.base + app.size;
        assertTrue("modules must not overlap", !overlap);

        System.out.println("[u2] loaded modules: " + memory.getLoadedModules());
    }
}
