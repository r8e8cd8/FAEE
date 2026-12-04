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

/** 函数元数据仓库：从 JSON 文件加载 FunctionDescriptor，禁止在代码里写死任何 App 地址。
 *  同时支持本模块格式（faee.function/v1）和现有 FAEE 发现结果（FAEE.target_function/v1）。 */
public final class FunctionRepository {
    private final Map<String, FunctionDescriptor> byName = new LinkedHashMap<>();

    public void load(Path jsonFile) throws IOException {
        Map<String, Object> m;
        try {
            m = Json.parseObject(Files.readString(jsonFile, StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            throw new IOException("JSON 解析失败: " + jsonFile + ": " + e.getMessage(), e);
        }
        try {
            String schema = Json.str(m, "schema");
            if (ExternalStaticImporter.SCHEMA.equals(schema)) {
                // 统一清单：外部静态工具（Blutter/DAE/AOTopsy）导入的多函数文件
                for (FunctionDescriptor d : ExternalStaticImporter.fromUnified(
                        Files.readString(jsonFile, StandardCharsets.UTF_8))) {
                    addChecked(d, jsonFile);
                }
                return;
            }
            FunctionDescriptor d = FunctionMetadataReader.isFaeeFormat(m)
                    ? FunctionMetadataReader.fromFaee(m) : FunctionDescriptor.fromMap(m);
            addChecked(d, jsonFile);
        } catch (RuntimeException e) {
            throw new IOException("函数元数据格式不符: " + jsonFile + ": " + e.getMessage(), e);
        }
    }

    private void addChecked(FunctionDescriptor d, Path jsonFile) throws IOException {
        if (d.name.isEmpty()) {
            throw new IOException("FunctionDescriptor 缺少 name: " + jsonFile);
        }
        byName.put(d.name, d);
    }

    public FunctionDescriptor get(String name) {
        return byName.get(name);
    }

    public List<FunctionDescriptor> all() {
        return new ArrayList<>(byName.values());
    }

    public void save(Path jsonFile, FunctionDescriptor d) throws IOException {
        if (jsonFile.getParent() != null) {
            Files.createDirectories(jsonFile.getParent());
        }
        Files.writeString(jsonFile, d.toJson(), StandardCharsets.UTF_8);
    }
}
