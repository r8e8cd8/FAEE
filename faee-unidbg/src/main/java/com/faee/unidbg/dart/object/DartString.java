package com.faee.unidbg.dart.object;

/** Dart 字符串：OneByteString(cid 94, Latin-1) / TwoByteString(cid 95, UTF-16LE)。
 *  布局：+0 tags(4)  +4 hash(4)  +8 length(Smi32)  +16 数据。 */
public final class DartString extends DartObject {
    public final int length;
    public final String text;

    public DartString(long addr, int cid, int size, int length, String text) {
        super(addr, cid, size, false, 0, true, null);
        this.length = length;
        this.text = text;
    }

    @Override
    void toJson(StringBuilder sb, int depth) {
        sb.append("{\"addr\": \"0x").append(Long.toHexString(addr)).append("\", \"class\": \"")
          .append(className).append("\", \"cid\": ").append(cid)
          .append(", \"length\": ").append(length).append(", \"size\": ").append(size)
          .append(", \"text\": \"");
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c < 0x20) {
                sb.append(String.format("\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        sb.append("\"}");
    }
}
