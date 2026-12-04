package com.faee.unidbg.dart.object;

import com.faee.unidbg.dart.ClassIds;
import com.faee.unidbg.dart.decode.TaggedValue;

/** 解码后的 Dart 对象（或 Smi）。valid=false 时 reason 说明为何无法解码。 */
public class DartObject {
    public final long addr;        // Smi 时为 0
    public final int cid;
    public final String className;
    public final int size;
    public final boolean isSmi;
    public final long smi;
    public final boolean valid;
    public final String reason;

    protected DartObject(long addr, int cid, int size, boolean isSmi, long smi,
                         boolean valid, String reason) {
        this.addr = addr; this.cid = cid; this.size = size; this.isSmi = isSmi; this.smi = smi;
        this.className = isSmi ? "Smi" : ClassIds.name(cid);
        this.valid = valid; this.reason = reason;
    }

    public static DartObject smi(long value) {
        return new DartObject(0, -1, 0, true, value, true, null);
    }

    public static DartObject invalid(long addr, String reason) {
        return new DartObject(addr, -1, 0, false, 0, false, reason);
    }

    static DartObject of(long addr, int cid, int size) {
        return new DartObject(addr, cid, size, false, 0, true, null);
    }

    public boolean isNull() {
        return !isSmi && cid == ClassIds.NULL;
    }

    public String toJson() {
        StringBuilder sb = new StringBuilder();
        toJson(sb, 0);
        return sb.toString();
    }

    void toJson(StringBuilder sb, int depth) {
        sb.append("{");
        if (isSmi) {
            sb.append("\"smi\": ").append(smi);
        } else {
            sb.append("\"addr\": \"0x").append(Long.toHexString(addr)).append("\"");
            sb.append(", \"cid\": ").append(cid);
            if (!valid) {
                sb.append(", \"valid\": false, \"reason\": \"").append(reason).append("\"");
            } else if (!isNull()) {
                sb.append(", \"class\": \"").append(className).append("\", \"size\": ").append(size);
            } else {
                sb.append(", \"class\": \"Null\"");
            }
        }
        sb.append("}");
    }

    /** 把 TaggedValue 转成简短 JSON（不递归展开）。 */
    static void tagToJson(StringBuilder sb, TaggedValue v) {
        switch (v.kind) {
            case SMI: sb.append("{\"smi\": ").append(v.smi).append("}"); break;
            case HEAP_OBJECT: sb.append("{\"heap\": \"0x").append(Long.toHexString(v.addr)).append("\"}"); break;
            default: sb.append("{\"invalid\": \"").append(v.reason).append("\"}"); break;
        }
    }
}
