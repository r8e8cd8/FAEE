package com.faee.unidbg.dart.function;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 统一函数描述符（步骤 10）。
 * 地址一律用「模块内 vaddr」表示，运行时由调用方加模块基址换算——禁止把某个 App 的绝对地址写死在这里。
 */
public final class FunctionDescriptor {
    public String name;
    public String fn;               // FAEE 函数编号（如 FAEE 发现结果里的 00398381）
    public String lib;              // 所属模块标记（pri / core / …）
    public String module;           // 模块名（libapp.so）
    public long entryVaddr;         // 模块内入口偏移
    public long innerVaddr;         // 可选：内层函数偏移（-1 = 无）
    public String callingConvention; // 见 DartCallingConvention
    public int paramCount;
    public String semantic;         // 人读语义说明
    public List<String> truthSource;
    public List<long[]> truth;      // [输入, 期望输出] 对（真机对照数据）

    public Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("fn", fn);
        m.put("lib", lib);
        m.put("module", module);
        m.put("entry_vaddr", String.format("0x%x", entryVaddr));
        if (innerVaddr >= 0) {
            m.put("inner_vaddr", String.format("0x%x", innerVaddr));
        }
        m.put("calling_convention", callingConvention);
        m.put("param_count", paramCount);
        m.put("semantic", semantic);
        if (truthSource != null) {
            m.put("truth_source", truthSource);
        }
        if (truth != null) {
            m.put("truth_count", truth.size());
        }
        return m;
    }

    public String toJson() {
        StringBuilder sb = new StringBuilder("{\n");
        sb.append("  \"name\": \"").append(name).append("\",\n");
        sb.append("  \"fn\": \"").append(fn).append("\",\n");
        sb.append("  \"lib\": \"").append(lib).append("\",\n");
        sb.append("  \"module\": \"").append(module).append("\",\n");
        sb.append("  \"entry_vaddr\": \"0x").append(Long.toHexString(entryVaddr)).append("\",\n");
        if (innerVaddr >= 0) {
            sb.append("  \"inner_vaddr\": \"0x").append(Long.toHexString(innerVaddr)).append("\",\n");
        }
        sb.append("  \"calling_convention\": \"").append(callingConvention).append("\",\n");
        sb.append("  \"param_count\": ").append(paramCount).append(",\n");
        sb.append("  \"semantic\": \"").append(semantic).append("\",\n");
        if (truthSource != null && !truthSource.isEmpty()) {
            sb.append("  \"truth_source\": [");
            for (int i = 0; i < truthSource.size(); i++) {
                sb.append(i > 0 ? ", " : "").append('"').append(truthSource.get(i)).append('"');
            }
            sb.append("],\n");
        }
        if (truth != null) {
            sb.append("  \"truth\": [\n");
            for (int i = 0; i < truth.size(); i++) {
                long[] t = truth.get(i);
                sb.append("    [").append(t[0]).append(", ").append(t[1]).append("]")
                  .append(i + 1 < truth.size() ? ",\n" : "\n");
            }
            sb.append("  ],\n");
        }
        // 去掉最后一个逗号
        int last = sb.lastIndexOf(",");
        if (sb.charAt(sb.length() - 2) == ',') {
            sb.deleteCharAt(sb.length() - 2);
        }
        sb.append("}\n");
        return sb.toString();
    }

    /** 最小 JSON 解析（仅支持本类导出的格式；key 顺序无关）。 */
    public static FunctionDescriptor fromJson(String json) {
        FunctionDescriptor d = new FunctionDescriptor();
        d.innerVaddr = -1;
        d.truth = new java.util.ArrayList<>();
        d.truthSource = new java.util.ArrayList<>();
        String v = str(json, "name");
        if (v != null) d.name = v;
        v = str(json, "fn");
        if (v != null) d.fn = v;
        v = str(json, "lib");
        if (v != null) d.lib = v;
        v = str(json, "module");
        if (v != null) d.module = v;
        v = str(json, "entry_vaddr");
        if (v != null) d.entryVaddr = Long.parseUnsignedLong(v.replace("0x", ""), 16);
        v = str(json, "inner_vaddr");
        if (v != null) d.innerVaddr = Long.parseUnsignedLong(v.replace("0x", ""), 16);
        v = str(json, "calling_convention");
        if (v != null) d.callingConvention = v;
        java.util.regex.Matcher pc = java.util.regex.Pattern
                .compile("\"param_count\"\\s*:\\s*(\\d+)").matcher(json);
        if (pc.find()) {
            d.paramCount = Integer.parseInt(pc.group(1));
        }
        v = str(json, "semantic");
        if (v != null) d.semantic = v;
        java.util.regex.Matcher ts = java.util.regex.Pattern
                .compile("\"truth_source\"\\s*:\\s*\\[(.*?)\\]", java.util.regex.Pattern.DOTALL)
                .matcher(json);
        if (ts.find()) {
            java.util.regex.Matcher q = java.util.regex.Pattern.compile("\"([^\"]+)\"").matcher(ts.group(1));
            while (q.find()) {
                d.truthSource.add(q.group(1));
            }
        }
                int ti = json.indexOf("\"truth\"");
        if (ti >= 0) {
            int open = json.indexOf('[', ti);
            int depth = 0;
            int close = -1;
            for (int i = open; i < json.length(); i++) {
                char c = json.charAt(i);
                if (c == '[') depth++;
                else if (c == ']') { depth--; if (depth == 0) { close = i; break; } }
            }
            if (open >= 0 && close > open) {
                String body = json.substring(open + 1, close);
                java.util.regex.Matcher pair = java.util.regex.Pattern
                        .compile("\\[\\s*(-?\\d+)\\s*,\\s*(-?\\d+)\\s*\\]").matcher(body);
                while (pair.find()) {
                    d.truth.add(new long[]{Long.parseLong(pair.group(1)), Long.parseLong(pair.group(2))});
                }
            }
        }
        return d;
    }

    private static String str(String json, String key) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }
}
