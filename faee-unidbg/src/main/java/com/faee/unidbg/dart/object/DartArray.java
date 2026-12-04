package com.faee.unidbg.dart.object;

import com.faee.unidbg.dart.decode.TaggedValue;

import java.util.List;

/** Dart 数组：Array(90) / ImmutableArray(91) / GrowableObjectArray(92)。
 *  布局（Dart 3.10.8，经真机 dump 实证）：
 *  +0 tags(4)  +4 观察为 Smi（逐对象递增，含义未定）  +8 type_arguments(压缩指针，样本中为 null)
 *  +12 length(Smi32)  +16 起为压缩指针元素。 */
public final class DartArray extends DartObject {
    public final int hashOrSmi;
    public final TaggedValue typeArguments;
    public final int length;
    public final List<DartObject> elements;
    public final boolean truncated;

    public DartArray(long addr, int cid, int size, int hashOrSmi, TaggedValue typeArguments,
              int length, List<DartObject> elements, boolean truncated) {
        super(addr, cid, size, false, 0, true, null);
        this.hashOrSmi = hashOrSmi;
        this.typeArguments = typeArguments;
        this.length = length;
        this.elements = elements;
        this.truncated = truncated;
    }

    @Override
    void toJson(StringBuilder sb, int depth) {
        sb.append("{\"addr\": \"0x").append(Long.toHexString(addr)).append("\", \"class\": \"")
          .append(className).append("\", \"cid\": ").append(cid)
          .append(", \"length\": ").append(length).append(", \"size\": ").append(size)
          .append(", \"type_arguments\": ");
        tagToJson(sb, typeArguments);
        sb.append(", \"elements\": [");
        for (int i = 0; i < elements.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            elements.get(i).toJson(sb, depth + 1);
        }
        sb.append("]");
        if (truncated) {
            sb.append(", \"truncated\": true");
        }
        sb.append("}");
    }
}
