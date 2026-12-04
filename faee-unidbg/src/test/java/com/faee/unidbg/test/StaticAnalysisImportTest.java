package com.faee.unidbg.test;

import com.faee.unidbg.dart.function.ExternalStaticImporter;
import com.faee.unidbg.dart.function.FunctionAddressResolver;
import com.faee.unidbg.dart.function.FunctionDescriptor;
import com.faee.unidbg.dart.function.FunctionRepository;
import org.junit.Test;

import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * 第一阶段"静态分析对接"验收：DAE / AOTopsy / Blutter 的静态产物能被导入 FAEE，
 * 用同一份统一函数描述驱动地址定位与断点；静态推断的调用约定必须标 unverified 且禁止调用。
 */
public class StaticAnalysisImportTest {

    /** Blutter asm/*.dart 的真实注释形态：// ** addr: 0x..., size: 0x... */
    private static final String BLUTTER_DART = String.join("\n",
            "class LicenseVault {",
            "  bool withdraw(int amount) {",
            "  // ** addr: 0x3d66c8, size: 0x3c",
            "    0x3d66c8: stp x29, x30, [x15, #-0x10]!",
            "  }",
            "  int checksum() {",
            "  // ** addr: 0x3d6710, size: 0x30",
            "    0x3d6710: sbfx x2, x1, #1, #0x1f",
            "  }",
            "}");

    /** DAE / AOTopsy 常见的 JSONL 形态。 */
    private static final String JSONL = String.join("\n",
            "{\"name\":\"LicenseVault.withdraw\",\"entry\":\"0x3d66c8\"}",
            "{\"name\":\"LicenseVault.checksum\",\"address\":\"0x3d6710\"}");

    @Test
    public void testImportBlutter() {
        List<FunctionDescriptor> fns = ExternalStaticImporter.fromBlutter(BLUTTER_DART);
        assertEquals(2, fns.size());
        assertEquals("withdraw", fns.get(0).name);
        assertEquals(0x3d66c8L, fns.get(0).entryVaddr);
        assertEquals("checksum", fns.get(1).name);
        assertEquals(0x3d6710L, fns.get(1).entryVaddr);
        for (FunctionDescriptor f : fns) {
            assertEquals("外部静态结果必须标 unverified", "unverified", f.callingConvention);
            assertTrue(f.semantic.contains("Blutter"));
        }
    }

    @Test
    public void testImportJsonLines() {
        List<FunctionDescriptor> fns = ExternalStaticImporter.fromJsonLines(JSONL);
        assertEquals(2, fns.size());
        assertEquals("LicenseVault.withdraw", fns.get(0).name);
        assertEquals(0x3d66c8L, fns.get(0).entryVaddr);
        assertEquals(0x3d6710L, fns.get(1).entryVaddr);
        assertEquals("unverified", fns.get(1).callingConvention);
    }

    @Test
    public void testUnifiedRoundTripAndAddressResolution() throws Exception {
        List<FunctionDescriptor> imported = ExternalStaticImporter.fromBlutter(BLUTTER_DART);
        String unified = ExternalStaticImporter.exportUnified(imported);
        assertTrue(unified.contains("faee.functions/v1"));

        List<FunctionDescriptor> reloaded = ExternalStaticImporter.fromUnified(unified);
        assertEquals(2, reloaded.size());

        // 通过临时文件走真实 load() 路径，验证统一清单可被仓库加载
        java.nio.file.Path tmp = java.nio.file.Files.createTempFile("faee-functions", ".json");
        java.nio.file.Files.writeString(tmp, unified, java.nio.charset.StandardCharsets.UTF_8);
        FunctionRepository repo = new FunctionRepository();
        repo.load(tmp);
        java.nio.file.Files.deleteIfExists(tmp);
        assertEquals(2, repo.all().size());
        for (FunctionDescriptor d : repo.all()) {
            assertEquals("unverified", d.callingConvention);
        }
        FunctionAddressResolver resolver = new FunctionAddressResolver(0x7b4f549000L, repo);
        long entry = resolver.entry("withdraw");
        assertEquals(0x7b4f549000L + 0x3d66c8L, entry);
        assertNotNull("地址应能反查回函数", resolver.functionAtEntry(entry));
        assertEquals("withdraw", resolver.functionAtEntry(entry).name);
        assertEquals(0x3d66c8L, resolver.toModuleOffset(entry));
    }

    @Test
    public void testUnverifiedCannotBeInvoked() {
        // 未验证约定只用于定位/断点；调用器（DartFunctionInvoker.validate）必须拒绝它。
        // 这里验证导入器不给它分配任何已验证约定，从而无法走到真实执行路径。
        FunctionDescriptor d = ExternalStaticImporter.fromBlutter(BLUTTER_DART).get(0);
        assertEquals("unverified", d.callingConvention);
        assertTrue("静态产物不带真机 truth", d.truth.isEmpty());
    }
}
