package com.faee.unidbg.dart.function;

import com.faee.unidbg.json.Json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 统一函数描述符（步骤 10）。
 * 地址一律用「模块内 vaddr」表示，运行时由调用方加模块基址换算——禁止把某个 App 的绝对地址写死在这里。
 *
 * 调用约定字段取值：
 *   "smi-stack-arg0"  已真机验证：单 Smi 参数走 [x15] 参数槽，Smi 返回
 *   "unverified"      来自 FAEE 静态发现结果，调用约定未经真机验证，只能定位/下断点，不能调用
 */
public final class FunctionDescriptor {
    public static final String SCHEMA = "faee.function/v1";

    public String name = "";
    public String fn = "";
    public String lib = "";
    public String module = "libapp.so";
    public long entryVaddr;
    /** 函数结束地址（不含），来自静态工具的函数边界；未知为 -1。 */
    public long endVaddr = -1;
    public long innerVaddr = -1;
    public String callingConvention = "unverified";
    public int paramCount;
    public String semantic = "";
    public final List<String> truthSource = new ArrayList<>();
    public final List<long[]> truth = new ArrayList<>();

    public Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("schema", SCHEMA);
        m.put("name", name);
        m.put("fn", fn);
        m.put("lib", lib);
        m.put("module", module);
        m.put("entry_vaddr", String.format("0x%x", entryVaddr));
        if (endVaddr >= 0) {
            m.put("end_vaddr", String.format("0x%x", endVaddr));
        }
        if (innerVaddr >= 0) {
            m.put("inner_vaddr", String.format("0x%x", innerVaddr));
        }
        m.put("calling_convention", callingConvention);
        m.put("param_count", paramCount);
        m.put("semantic", semantic);
        if (!truthSource.isEmpty()) {
            m.put("truth_source", truthSource);
        }
        if (!truth.isEmpty()) {
            List<Object> t = new ArrayList<>();
            for (long[] p : truth) {
                t.add(new long[]{p[0], p[1]});
            }
            m.put("truth", t);
        }
        return m;
    }

    public String toJson() {
        return Json.write(toMap());
    }

    public static FunctionDescriptor fromMap(Map<String, Object> m) {
        FunctionDescriptor d = new FunctionDescriptor();
        d.name = orEmpty(Json.str(m, "name"));
        d.fn = orEmpty(Json.str(m, "fn"));
        d.lib = orEmpty(Json.str(m, "lib"));
        d.module = m.containsKey("module") ? orEmpty(Json.str(m, "module")) : "libapp.so";
        Long entry = Json.num(m, "entry_vaddr");
        if (entry == null) {
            throw new IllegalArgumentException("FunctionDescriptor 缺少 entry_vaddr");
        }
        d.entryVaddr = entry;
        Long end = Json.num(m, "end_vaddr");
        d.endVaddr = end == null ? -1 : end;
        Long inner = Json.num(m, "inner_vaddr");
        d.innerVaddr = inner == null ? -1 : inner;
        d.callingConvention = m.containsKey("calling_convention")
                ? orEmpty(Json.str(m, "calling_convention")) : "unverified";
        Long pc = Json.num(m, "param_count");
        d.paramCount = pc == null ? 0 : pc.intValue();
        d.semantic = orEmpty(Json.str(m, "semantic"));
        List<Object> src = Json.arr(m, "truth_source");
        if (src != null) {
            for (Object o : src) {
                if (o instanceof String) {
                    d.truthSource.add((String) o);
                }
            }
        }
        List<Object> tr = Json.arr(m, "truth");
        if (tr != null) {
            for (Object o : tr) {
                if (o instanceof List && ((List<?>) o).size() == 2) {
                    List<?> p = (List<?>) o;
                    d.truth.add(new long[]{((Number) p.get(0)).longValue(), ((Number) p.get(1)).longValue()});
                }
            }
        }
        return d;
    }

    private static String orEmpty(String s) {
        return s == null ? "" : s;
    }

    public static FunctionDescriptor fromJson(String json) {
        return fromMap(Json.parseObject(json));
    }
}
