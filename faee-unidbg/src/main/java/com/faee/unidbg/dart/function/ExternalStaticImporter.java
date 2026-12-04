package com.faee.unidbg.dart.function;

import com.faee.unidbg.json.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 外部静态分析工具产物导入（第一阶段"静态分析对接"）。
 *
 * DAE / AOTopsy / Blutter 负责"代码在哪里、大致做什么"；FAEE 负责"让它跑起来、在内部下断点"。
 * 本类只从静态产物里抽取可验证的地址事实（入口 vaddr / 代码范围 / 名字），
 * 调用约定一律标 "unverified" —— 静态结果不能证明参数落点，禁止直接调用。
 *
 * 支持的产物：
 *  - FAEE 统一格式 faee.functions/v1（本模块导出，首选）
 *  - Blutter asm/*.dart 里的 "// ** addr: 0x..., size: 0x..." 注释
 *  - DAE / AOTopsy 的 JSONL（每行含 name + entry/address 字段）
 */
public final class ExternalStaticImporter {

    public static final String SCHEMA = "faee.functions/v1";

    private static final Pattern BLUTTER_ADDR = Pattern.compile(
            "//\\s*\\*\\*\\s*addr:\\s*(0x[0-9a-fA-F]+)\\s*,\\s*size:\\s*(0x[0-9a-fA-F]+)");
    /** Dart 方法签名：可选返回类型 + 方法名 + '('；跳过 class 声明行。 */
    private static final Pattern BLUTTER_SIG = Pattern.compile(
            "^\\s*(?:(?:static\\s+|final\\s+|const\\s+)*[\\w$<>,\\s?]+\\s+)?([A-Za-z_$][\\w$]*)\\s*\\(");

    private ExternalStaticImporter() {
    }

    /** 按文件扩展名/内容自动识别格式并导入。 */
    public static List<FunctionDescriptor> importFile(Path file) throws IOException {
        String text = Files.readString(file, StandardCharsets.UTF_8);
        String head = text.length() > 4096 ? text.substring(0, 4096) : text;
        if (head.contains("\"" + "schema" + "\"") && head.contains(SCHEMA)) {
            return fromUnified(text);
        }
        if (file.toString().endsWith(".dart")) {
            return fromBlutter(text);
        }
        if (file.toString().endsWith(".jsonl") || file.toString().endsWith(".ndjson")) {
            return fromJsonLines(text);
        }
        throw new IOException("无法识别的静态分析产物格式: " + file);
    }

    /** 导入统一清单格式 faee.functions/v1。 */
    public static List<FunctionDescriptor> fromUnified(String json) {
        Map<String, Object> root = Json.parseObject(json);
        String schema = Json.str(root, "schema");
        if (!SCHEMA.equals(schema)) {
            throw new IllegalArgumentException("期望 schema=" + SCHEMA + "，实际 " + schema);
        }
        List<Object> arr = Json.arr(root, "functions");
        List<FunctionDescriptor> out = new ArrayList<>();
        if (arr == null) {
            return out;
        }
        for (Object o : arr) {
            if (o instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> m = (Map<String, Object>) o;
                FunctionDescriptor d = FunctionDescriptor.fromMap(m);
                requireUnverified(d);
                out.add(d);
            }
        }
        return out;
    }

    /**
     * 从 Blutter 的 asm/*.dart 导入：每条 "// ** addr: 0x..., size: 0x..." 对应一个函数，
     * 函数名取紧邻其上的 Dart 方法签名行。
     */
    public static List<FunctionDescriptor> fromBlutter(String dartText) {
        String[] lines = dartText.split("\\R");
        List<FunctionDescriptor> out = new ArrayList<>();
        String pendingName = "";
        for (String line : lines) {
            Matcher sig = BLUTTER_SIG.matcher(line);
            if (sig.find() && !line.trim().startsWith("//")) {
                pendingName = sig.group(1);
            }
            Matcher m = BLUTTER_ADDR.matcher(line);
            if (!m.find()) {
                continue;
            }
            long addr = Json.parseHexOrDec(m.group(1));
            FunctionDescriptor d = new FunctionDescriptor();
            d.name = pendingName.isEmpty() ? String.format("sub_0x%x", addr) : pendingName;
            d.entryVaddr = addr;
            d.callingConvention = "unverified";   // 静态产物不证明参数落点
            d.semantic = "Blutter 静态产物（addr/size 来自 asm/*.dart，代码范围 size=0x"
                    + Long.toHexString(Json.parseHexOrDec(m.group(2))) + "）";
            out.add(d);
            pendingName = "";
        }
        return out;
    }

    /** 从 DAE / AOTopsy 的 JSONL 导入：每行 {"name": ..., "entry": "0x..."}。 */
    public static List<FunctionDescriptor> fromJsonLines(String text) {
        List<FunctionDescriptor> out = new ArrayList<>();
        for (String line : text.split("\\R")) {
            if (line.trim().isEmpty()) {
                continue;
            }
            Map<String, Object> m = Json.parseObject(line);
            String name = Json.str(m, "name");
            Long entry = Json.num(m, "entry");
            if (entry == null) {
                entry = Json.num(m, "address");
            }
            if (name == null || entry == null) {
                continue;   // 非函数行（如 signal/class 摘要）跳过
            }
            FunctionDescriptor d = new FunctionDescriptor();
            d.name = name;
            d.entryVaddr = entry;
            d.callingConvention = "unverified";
            d.semantic = "外部静态工具产物（JSONL）";
            out.add(d);
        }
        return out;
    }

    /** 外部静态结果一律不得带已验证调用约定——防止把静态推断当真机事实。 */
    private static void requireUnverified(FunctionDescriptor d) {
        if (!"unverified".equals(d.callingConvention)) {
            throw new IllegalArgumentException("外部静态导入的函数 " + d.name
                    + " 调用约定必须是 unverified，实际 " + d.callingConvention);
        }
    }

    /** 把导入结果导出为统一清单，供团队共享/版本管理。 */
    public static String exportUnified(List<FunctionDescriptor> functions) {
        List<Object> arr = new ArrayList<>();
        for (FunctionDescriptor d : functions) {
            requireUnverified(d);
            arr.add(d.toMap());
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("schema", SCHEMA);
        root.put("functions", arr);
        return Json.write(root);
    }
}
