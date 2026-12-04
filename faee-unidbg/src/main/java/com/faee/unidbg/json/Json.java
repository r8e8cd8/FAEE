package com.faee.unidbg.json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 最小 JSON 读写（无第三方依赖）。
 * 解析结果：对象 = LinkedHashMap&lt;String,Object&gt;，数组 = ArrayList&lt;Object&gt;，
 * 字符串 = String，整数 = Long，小数 = Double，布尔 = Boolean，null = null。
 */
public final class Json {

    private Json() {
    }

    // ------------------------------------------------------------------ 解析

    public static Map<String, Object> parseObject(String text) {
        Parser p = new Parser(text);
        Object v = p.value();
        p.ws();
        if (!p.done()) {
            throw new IllegalArgumentException("JSON 尾部有多余内容，位置 " + p.pos);
        }
        if (!(v instanceof Map)) {
            throw new IllegalArgumentException("JSON 顶层不是对象");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) v;
        return m;
    }

    private static final class Parser {
        final String s;
        int pos;

        Parser(String s) {
            this.s = s;
        }

        boolean done() {
            return pos >= s.length();
        }

        void ws() {
            while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) {
                pos++;
            }
        }

        char peek() {
            if (done()) {
                throw new IllegalArgumentException("JSON 意外结束");
            }
            return s.charAt(pos);
        }

        void expect(char c) {
            if (peek() != c) {
                throw new IllegalArgumentException("JSON 期望 '" + c + "'，位置 " + pos + " 实际 '" + peek() + "'");
            }
            pos++;
        }

        Object value() {
            ws();
            char c = peek();
            switch (c) {
                case '{': return object();
                case '[': return array();
                case '"': return string();
                case 't': literal("true"); return Boolean.TRUE;
                case 'f': literal("false"); return Boolean.FALSE;
                case 'n': literal("null"); return null;
                default: return number();
            }
        }

        void literal(String lit) {
            if (!s.startsWith(lit, pos)) {
                throw new IllegalArgumentException("JSON 非法字面量，位置 " + pos);
            }
            pos += lit.length();
        }

        Map<String, Object> object() {
            expect('{');
            Map<String, Object> m = new LinkedHashMap<>();
            ws();
            if (peek() == '}') {
                pos++;
                return m;
            }
            while (true) {
                ws();
                if (peek() != '"') {
                    throw new IllegalArgumentException("JSON 对象键必须是字符串，位置 " + pos);
                }
                String k = string();
                ws();
                expect(':');
                m.put(k, value());
                ws();
                char c = peek();
                pos++;
                if (c == '}') {
                    return m;
                }
                if (c != ',') {
                    throw new IllegalArgumentException("JSON 对象期望 ',' 或 '}'，位置 " + (pos - 1));
                }
            }
        }

        List<Object> array() {
            expect('[');
            List<Object> l = new ArrayList<>();
            ws();
            if (peek() == ']') {
                pos++;
                return l;
            }
            while (true) {
                l.add(value());
                ws();
                char c = peek();
                pos++;
                if (c == ']') {
                    return l;
                }
                if (c != ',') {
                    throw new IllegalArgumentException("JSON 数组期望 ',' 或 ']'，位置 " + (pos - 1));
                }
            }
        }

        String string() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (true) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    char e = s.charAt(pos++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            sb.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                            pos += 4;
                            break;
                        default:
                            throw new IllegalArgumentException("JSON 非法转义 \\" + e);
                    }
                } else {
                    sb.append(c);
                }
            }
        }

        Object number() {
            int start = pos;
            if (peek() == '-') {
                pos++;
            }
            boolean isDouble = false;
            while (!done()) {
                char c = s.charAt(pos);
                if (c >= '0' && c <= '9') {
                    pos++;
                } else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                    isDouble = true;
                    pos++;
                } else {
                    break;
                }
            }
            String t = s.substring(start, pos);
            if (t.isEmpty() || t.equals("-")) {
                throw new IllegalArgumentException("JSON 非法数字，位置 " + start);
            }
            return isDouble ? (Object) Double.parseDouble(t) : (Object) Long.parseLong(t);
        }
    }

    // ------------------------------------------------------------------ 写出

    public static String write(Object v) {
        StringBuilder sb = new StringBuilder();
        writeValue(sb, v, 0);
        sb.append('\n');
        return sb.toString();
    }

    private static void writeValue(StringBuilder sb, Object v, int indent) {
        if (v == null) {
            sb.append("null");
        } else if (v instanceof String) {
            writeString(sb, (String) v);
        } else if (v instanceof Boolean || v instanceof Long || v instanceof Integer
                || v instanceof Double) {
            sb.append(v);
        } else if (v instanceof Number) {
            sb.append(v.toString());
        } else if (v instanceof Map) {
            writeObject(sb, castMap(v), indent);
        } else if (v instanceof List) {
            writeArray(sb, castList(v), indent);
        } else if (v instanceof Object[]) {
            writeArray(sb, java.util.Arrays.asList((Object[]) v), indent);
        } else if (v instanceof long[]) {
            List<Object> l = new ArrayList<>();
            for (long x : (long[]) v) {
                l.add(x);
            }
            writeArray(sb, l, indent);
        } else {
            writeString(sb, v.toString());
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Object v) {
        return (Map<String, Object>) v;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> castList(Object v) {
        return (List<Object>) v;
    }

    private static void newline(StringBuilder sb, int indent) {
        sb.append('\n');
        for (int i = 0; i < indent; i++) {
            sb.append("  ");
        }
    }

    private static void writeObject(StringBuilder sb, Map<String, Object> m, int indent) {
        if (m.isEmpty()) {
            sb.append("{}");
            return;
        }
        sb.append('{');
        int n = 0;
        for (Map.Entry<String, Object> e : m.entrySet()) {
            if (n++ > 0) {
                sb.append(',');
            }
            newline(sb, indent + 1);
            writeString(sb, e.getKey());
            sb.append(": ");
            writeValue(sb, e.getValue(), indent + 1);
        }
        newline(sb, indent);
        sb.append('}');
    }

    private static void writeArray(StringBuilder sb, List<Object> l, int indent) {
        // 元素全是标量时写成单行，便于阅读
        boolean scalars = true;
        for (Object o : l) {
            if (o instanceof Map || o instanceof List) {
                scalars = false;
                break;
            }
        }
        if (l.isEmpty()) {
            sb.append("[]");
            return;
        }
        sb.append('[');
        for (int i = 0; i < l.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            if (!scalars) {
                newline(sb, indent + 1);
            }
            writeValue(sb, l.get(i), indent + 1);
        }
        if (!scalars) {
            newline(sb, indent);
        }
        sb.append(']');
    }

    public static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
    }

    // ------------------------------------------------------------------ 取值辅助

    public static String str(Map<String, Object> m, String key) {
        Object v = m.get(key);
        return v instanceof String ? (String) v : null;
    }

    public static Long num(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (v instanceof Long) return (Long) v;
        if (v instanceof Double) return (long) (double) (Double) v;
        if (v instanceof String) return parseHexOrDec((String) v);
        return null;
    }

    public static Map<String, Object> obj(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (v instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> o = (Map<String, Object>) v;
            return o;
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    public static List<Object> arr(Map<String, Object> m, String key) {
        Object v = m.get(key);
        return v instanceof List ? (List<Object>) v : null;
    }

    /** 解析 "0x1f" 或 "123"；无法解析返回 null。 */
    public static Long parseHexOrDec(String s) {
        if (s == null) {
            return null;
        }
        String t = s.trim();
        try {
            if (t.startsWith("0x") || t.startsWith("0X")) {
                return Long.parseUnsignedLong(t.substring(2), 16);
            }
            return Long.parseLong(t);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
