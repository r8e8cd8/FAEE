package com.faee.unidbg.dart.function;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 函数元数据仓库：从 JSON 文件加载 FunctionDescriptor，禁止在代码里写死任何 App 地址。 */
public final class FunctionRepository {
    private final Map<String, FunctionDescriptor> byName = new LinkedHashMap<>();

    public void load(Path jsonFile) throws IOException {
        FunctionDescriptor d = FunctionDescriptor.fromJson(
                Files.readString(jsonFile, StandardCharsets.UTF_8));
        if (d.name == null || d.name.isEmpty()) {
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
        Files.createDirectories(jsonFile.getParent());
        Files.writeString(jsonFile, d.toJson(), StandardCharsets.UTF_8);
    }
}
