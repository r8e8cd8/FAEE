package com.faee.unidbg.dart.object;

import java.util.List;

/** Dart 闭包（cid 57）。字段布局未在 SDK 头中逐步实证，按实例槽扫描；
 *  其中指向 Function 对象（cid 7）的槽作为 function 关联输出。 */
public final class DartClosure extends DartInstance {
    public final DartObject function;   // 可能为 null（未找到 Function 槽）
    public final int functionSlotIndex; // -1 表示未找到

    public DartClosure(long addr, int cid, int size, List<com.faee.unidbg.dart.decode.TaggedValue> slots,
                DartObject function, int functionSlotIndex) {
        super(addr, cid, size, slots);
        this.function = function;
        this.functionSlotIndex = functionSlotIndex;
    }

    @Override
    void toJson(StringBuilder sb, int depth) {
        sb.append("{\"addr\": \"0x").append(Long.toHexString(addr))
          .append("\", \"class\": \"Closure\", \"cid\": ").append(cid).append(", \"size\": ").append(size);
        if (function != null) {
            sb.append(", \"function_slot\": ").append(functionSlotIndex).append(", \"function\": ");
            function.toJson(sb, depth + 1);
        } else {
            sb.append(", \"function\": null");
        }
        sb.append("}");
    }
}
