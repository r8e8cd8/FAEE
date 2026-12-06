package com.faee.unidbg.vm;

import com.faee.unidbg.json.Json;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * U11 VM 模式的偏移配置：从 .vm.json 读取，不解析 C 头文件。
 *
 * .vm.json 由 unicorn_poc/native_probe/gen_probe_config.py --json 从官方符号表生成，
 * 与 faee_probe_config.h 同源；本类只读该 JSON，并对 libflutter/libapp 做 sha256 校验
 * （sha 来自同源 runtime profile，缺失则跳过并在 ledger 记账，绝不伪造）。
 */
public final class VmOffsets {

    /** 校验结果：每个文件的 expected/actual/是否匹配。 */
    public static final class ShaCheck {
        public final String name;
        public final String expected;
        public final String actual;
        public final boolean matched;
        public final boolean checked;

        ShaCheck(String name, String expected, String actual, boolean matched, boolean checked) {
            this.name = name;
            this.expected = expected;
            this.actual = actual;
            this.matched = matched;
            this.checked = checked;
        }

        @Override
        public String toString() {
            if (!checked) {
                return name + ": sha256 未在 profile 中提供，跳过校验";
            }
            return name + ": " + (matched ? "OK" : "MISMATCH")
                    + " expected=" + expected + " actual=" + actual;
        }
    }

    private final String profileId;
    /** Dart_InitializeParams.version；缺省 9 兼容旧 profile（Dart 3.11.5）。 */
    private final int initializeParamsVersion;
    private final Map<String, Long> vmApi;
    private final Map<String, Long> snapshot;
    private final Map<String, Long> flags;
    private final Map<String, Long> sentinels;
    private final Map<String, Long> support;
    private final long[] dlrtSlots;
    private final long vmInstrSz;
    private final long isoInstrSz;
    private final String dartInitFirst32;
    private final Map<String, String> shaExpected;

    private VmOffsets(Map<String, Object> root) {
        this.profileId = (String) root.get("profile_id");
        Object v = root.get("initialize_params_version");
        this.initializeParamsVersion = v == null ? 9 : Integer.parseInt(String.valueOf(v));
        this.vmApi = longs(root, "vm_api_offsets");
        this.snapshot = longs(root, "snapshot_symbols");
        this.flags = longs(root, "flags");
        // Q1：Java 独立 VM 的 heapBase 已改由模拟器自己分配的 8GiB reserve 基址提供，
        // 不再需要 null_ 哨兵地址。sentinels 成为可选字段（旧的带符号 profile 仍可保留）。
        // 真机 C 探针仍需它做一次性 oracle 采集，与脱机运行期无关。
        this.sentinels = optionalLongs(root, "sentinels");
        this.support = longs(root, "support_offsets");

        Object dl = root.get("dlrt_slots");
        if (!(dl instanceof java.util.List)) {
            throw new IllegalArgumentException(".vm.json 缺 dlrt_slots");
        }
        java.util.List<?> slots = (java.util.List<?>) dl;
        this.dlrtSlots = new long[slots.size()];
        for (int i = 0; i < slots.size(); i++) {
            this.dlrtSlots[i] = parseHex(slots.get(i));
        }

        Map<String, Object> sizes = obj(root, "instruction_sizes");
        this.vmInstrSz = parseHex(sizes.get("vm_instr_sz"));
        this.isoInstrSz = parseHex(sizes.get("iso_instr_sz"));
        this.dartInitFirst32 = (String) root.get("dart_init_first32");
        this.shaExpected = strings(obj(root, "sha256_expected"));
    }

    public static VmOffsets load(Path jsonPath) throws IOException {
        String text = Files.readString(jsonPath);
        return new VmOffsets(Json.parseObject(text));
    }

    public String profileId() {
        return profileId;
    }

    /** Dart API 初始化结构体版本（DART_INITIALIZE_PARAMS_CURRENT_VERSION）。 */
    public int initializeParamsVersion() {
        return initializeParamsVersion;
    }

    public long api(String name) {
        Long v = vmApi.get(name);
        if (v == null) {
            throw new IllegalArgumentException("VM API 偏移缺失: " + name);
        }
        return v;
    }

    public boolean hasApi(String name) {
        return vmApi.containsKey(name);
    }

    public long snapshot(String name) {
        Long v = snapshot.get(name);
        if (v == null) {
            throw new IllegalArgumentException("snapshot 符号缺失: " + name);
        }
        return v;
    }

    public long flag(String name) {
        Long v = flags.get(name);
        if (v == null) {
            throw new IllegalArgumentException("flag 偏移缺失: " + name);
        }
        return v;
    }

    public long sentinel(String name) {
        Long v = sentinels.get(name);
        if (v == null) {
            throw new IllegalArgumentException("sentinel 缺失: " + name);
        }
        return v;
    }

    public long support(String name) {
        Long v = support.get(name);
        if (v == null) {
            throw new IllegalArgumentException("support 偏移缺失: " + name);
        }
        return v;
    }

    public long[] dlrtSlots() {
        return dlrtSlots.clone();
    }

    public long vmInstrSz() {
        return vmInstrSz;
    }

    public long isoInstrSz() {
        return isoInstrSz;
    }

    public byte[] dartInitFirst32() {
        if (dartInitFirst32 == null || dartInitFirst32.length() != 64) {
            throw new IllegalStateException("Dart_Initialize 指纹不是 32 字节");
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            out[i] = (byte) Integer.parseInt(dartInitFirst32.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    /** 校验一个 SO 的 sha256；expected 缺失时 checked=false，不伪造。 */
    public ShaCheck verify(String soName, Path soPath) throws IOException {
        String expected = shaExpected.get(soName);
        if (expected == null) {
            return new ShaCheck(soName, null, null, false, false);
        }
        String actual = sha256(soPath);
        return new ShaCheck(soName, expected, actual, expected.equalsIgnoreCase(actual), true);
    }

    private static String sha256(Path p) throws IOException {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(Files.readAllBytes(p));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) {
                sb.append(String.format("%02x", b & 0xff));
            }
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(Map<String, Object> root, String key) {
        Object v = root.get(key);
        if (!(v instanceof Map)) {
            throw new IllegalArgumentException(".vm.json 缺对象字段: " + key);
        }
        return (Map<String, Object>) v;
    }

    private static Map<String, Long> longs(Map<String, Object> root, String key) {
        Map<String, Object> o = obj(root, key);
        Map<String, Long> out = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : o.entrySet()) {
            out.put(e.getKey(), parseHex(e.getValue()));
        }
        return Collections.unmodifiableMap(out);
    }

    /** 可选字段：缺对象时返回空 map（Q1 后 sentinels 不再是运行期必需）。 */
    private static Map<String, Long> optionalLongs(Map<String, Object> root, String key) {
        Object v = root.get(key);
        if (!(v instanceof Map)) {
            return Collections.emptyMap();
        }
        Map<String, Long> out = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : ((Map<String, Object>) v).entrySet()) {
            out.put(e.getKey(), parseHex(e.getValue()));
        }
        return Collections.unmodifiableMap(out);
    }

    /** 该 profile 是否带有指定哨兵（用于诊断分支避免缺字段异常）。 */
    public boolean hasSentinel(String name) {
        return sentinels.containsKey(name);
    }

    private static Map<String, String> strings(Map<String, Object> o) {
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : o.entrySet()) {
            out.put(e.getKey(), e.getValue() == null ? null : String.valueOf(e.getValue()));
        }
        return Collections.unmodifiableMap(out);
    }

    private static long parseHex(Object v) {
        if (v == null) {
            throw new IllegalArgumentException("偏移值为 null");
        }
        String s = String.valueOf(v);
        return java.lang.Long.decode(s.startsWith("0x") || s.startsWith("0X") ? s : "0x" + s);
    }
}
