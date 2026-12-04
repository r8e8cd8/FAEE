package com.faee.unidbg.dart.function;

import com.faee.unidbg.json.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * 读取现有 FAEE 函数发现结果（schema = FAEE.target_function/v1，由 flutter-aot-inspector 生成），
 * 转成统一的 FunctionDescriptor —— 避免两个模块各自维护一套互不兼容的函数元数据。
 *
 * 映射：signature.name/lib → name/lib；wrapper.entry → entry_vaddr；signature.fixed → param_count；
 *       calling_convention 固定为 "unverified"（FAEE 静态结果里参数落点尚未经真机验证，只能定位/下断点）。
 */
public final class FunctionMetadataReader {

    public static final String FAEE_SCHEMA = "FAEE.target_function/v1";

    private FunctionMetadataReader() {
    }

    public static boolean isFaeeFormat(Map<String, Object> m) {
        return FAEE_SCHEMA.equals(Json.str(m, "schema"));
    }

    public static FunctionDescriptor read(Path faeeTargetFunctionJson) throws IOException {
        Map<String, Object> m = Json.parseObject(Files.readString(faeeTargetFunctionJson, StandardCharsets.UTF_8));
        if (!isFaeeFormat(m)) {
            throw new IOException("不是 " + FAEE_SCHEMA + " 格式: " + faeeTargetFunctionJson);
        }
        return fromFaee(m);
    }

    public static FunctionDescriptor fromFaee(Map<String, Object> m) {
        Map<String, Object> sig = Json.obj(m, "signature");
        Map<String, Object> wrapper = Json.obj(m, "wrapper");
        Map<String, Object> selection = Json.obj(m, "selection");
        Map<String, Object> app = Json.obj(m, "app");
        if (sig == null || wrapper == null) {
            throw new IllegalArgumentException("FAEE target_function 缺少 signature 或 wrapper");
        }
        FunctionDescriptor d = new FunctionDescriptor();
        d.name = orEmpty(Json.str(sig, "name"));
        d.lib = orEmpty(Json.str(sig, "lib"));
        Long entry = Json.num(wrapper, "entry");
        if (entry == null) {
            throw new IllegalArgumentException("FAEE target_function 的 wrapper 缺少 entry");
        }
        d.entryVaddr = entry;
        Long fixed = Json.num(sig, "fixed");
        Long implicit = Json.num(sig, "implicit");
        d.paramCount = (fixed == null ? 0 : fixed.intValue()) + (implicit == null ? 0 : implicit.intValue());
        d.callingConvention = "unverified";
        if (selection != null) {
            d.semantic = orEmpty(Json.str(selection, "why"));
        }
        if (app != null && Json.str(app, "name") != null) {
            d.module = "libapp.so";
            d.fn = "app:" + Json.str(app, "name");
        }
        return d;
    }

    private static String orEmpty(String s) {
        return s == null ? "" : s;
    }
}
