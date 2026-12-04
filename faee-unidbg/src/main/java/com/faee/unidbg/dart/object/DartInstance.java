package com.faee.unidbg.dart.object;

import com.faee.unidbg.dart.decode.TaggedValue;

import java.util.List;

/** 普通 Dart 实例对象：布局未知时按 4 字节压缩指针槽扫描（从 +4 到对象末尾）。
 *  注意：其中可能混有非指针的原始数据（如未装箱字段），槽值仅供参考，不是字段语义。 */
public class DartInstance extends DartObject {
    public final List<TaggedValue> slots;

    public DartInstance(long addr, int cid, int size, List<TaggedValue> slots) {
        super(addr, cid, size, false, 0, true, null);
        this.slots = slots;
    }

    @Override
    void toJson(StringBuilder sb, int depth) {
        sb.append("{\"addr\": \"0x").append(Long.toHexString(addr)).append("\", \"class\": \"")
          .append(className).append("\", \"cid\": ").append(cid).append(", \"size\": ").append(size)
          .append(", \"slots\": [");
        for (int i = 0; i < slots.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            tagToJson(sb, slots.get(i));
        }
        sb.append("]}");
    }
}
