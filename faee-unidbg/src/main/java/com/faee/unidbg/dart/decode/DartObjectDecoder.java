package com.faee.unidbg.dart.decode;

import com.faee.unidbg.dart.ClassIds;
import com.faee.unidbg.dart.object.DartArray;
import com.faee.unidbg.dart.object.DartClosure;
import com.faee.unidbg.dart.object.DartInstance;
import com.faee.unidbg.dart.object.DartObject;
import com.faee.unidbg.dart.object.DartString;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 从模拟内存解码 Dart 对象。输入是 tagged 指针，输出 DartObject 树。
 * 非法对象检测：地址未落在已 dump 的对象图中 / 未对齐 / 读取越界 / cid 与对象头不符，均标记 valid=false。
 */
public final class DartObjectDecoder {
    public static final int HEADER_STRINGS = 16;
    public static final int HEADER_ARRAYS = 16;
    public static final int DEFAULT_MAX_DEPTH = 2;

    private final Backend backend;
    private final long heapBase;
    private final Map<Long, Integer> known;   // 对象地址 -> size（已 dump 的对象图）
    private final int maxDepth;
    private final Map<Long, DartObject> cache = new HashMap<>();
    private int budget = 20000;

    /** sizes：已 dump 对象图的 地址 -> 对象尺寸 索引（来自 SnapshotReader.index）。 */
    public DartObjectDecoder(Backend backend, long heapBase, Map<Long, Integer> sizes, int maxDepth) {
        this.backend = backend;
        this.heapBase = heapBase;
        this.known = new HashMap<>(sizes);
        this.maxDepth = maxDepth;
    }

    public long heapBase() {
        return heapBase;
    }

    public int readU32(long addr) {
        byte[] b = backend.mem_read(addr, 4);
        return (b[0] & 0xFF) | (b[1] & 0xFF) << 8 | (b[2] & 0xFF) << 16 | (b[3] & 0xFF) << 24;
    }

    /** 解码 32 位压缩 tagged 值。 */
    public DartObject decodeCompressed(int raw, int depth) {
        TaggedValue v = TaggedValueDecoder.compressed(raw, heapBase);
        return toObject(v, depth);
    }

    /** 解码 64 位完整 tagged 值。 */
    public DartObject decodeFull(long raw) {
        return toObject(TaggedValueDecoder.full(raw, heapBase, Long.MAX_VALUE), 0);
    }

    private DartObject toObject(TaggedValue v, int depth) {
        if (v.kind == TaggedValue.Kind.SMI) {
            return DartObject.smi(v.smi);
        }
        if (v.kind == TaggedValue.Kind.INVALID) {
            return DartObject.invalid(v.raw, v.reason);
        }
        if (depth > maxDepth) {
            return DartObject.invalid(v.addr, "超过最大解码深度 " + maxDepth);
        }
        return decodeAt(v.addr, depth);
    }

    /** 解码位于 addr（已去 tag）的堆对象。 */
    public DartObject decodeAt(long addr) {
        return decodeAt(addr, 0);
    }

    private DartObject decodeAt(long addr, int depth) {
        DartObject hit = cache.get(addr);
        if (hit != null) {
            return hit;
        }
        if ((addr & 7) != 0) {
            return DartObject.invalid(addr, "对象地址未 8 字节对齐");
        }
        Integer sizeBox = known.get(addr);
        if (sizeBox == null) {
            return DartObject.invalid(addr, "对象不在已 dump 的对象图中");
        }
        int size = sizeBox;
        if (size < 8) {
            return DartObject.invalid(addr, "对象尺寸非法 " + size);
        }
        if (--budget < 0) {
            return DartObject.invalid(addr, "解码预算耗尽");
        }
        int header;
        try {
            header = readU32(addr);
        } catch (BackendException e) {
            return DartObject.invalid(addr, "读取失败: " + e.getMessage());
        }
        int cid = (header >>> 12) & 0xFFFFF;
        DartObject out;
        try {
            if (cid == ClassIds.ONE_BYTE_STRING || cid == ClassIds.TWO_BYTE_STRING) {
                out = decodeString(addr, cid, size);
            } else if (cid == ClassIds.ARRAY || cid == ClassIds.IMMUTABLE_ARRAY
                    || cid == ClassIds.GROWABLE_OBJECT_ARRAY) {
                out = decodeArray(addr, cid, size, depth);
            } else if (cid == ClassIds.CLOSURE) {
                out = decodeClosure(addr, cid, size, depth);
            } else {
                out = new DartInstance(addr, cid, size, scanSlots(addr, size, 4));
            }
        } catch (BackendException e) {
            out = DartObject.invalid(addr, "读取失败: " + e.getMessage());
        }
        cache.put(addr, out);
        return out;
    }

    private DartObject decodeString(long addr, int cid, int size) {
        int length = readU32(addr + 8) >> 1;
        int nbytes = length * (cid == ClassIds.ONE_BYTE_STRING ? 1 : 2);
        if (length < 0 || HEADER_STRINGS + nbytes > size) {
            return DartObject.invalid(addr, "字符串长度越界 length=" + length + " size=" + size);
        }
        byte[] body = backend.mem_read(addr + HEADER_STRINGS, nbytes);
        String text = new String(body, cid == ClassIds.ONE_BYTE_STRING
                ? StandardCharsets.ISO_8859_1 : StandardCharsets.UTF_16LE);
        return new DartString(addr, cid, size, length, text);
    }

    private DartObject decodeArray(long addr, int cid, int size, int depth) {
        int hashOrSmi = readU32(addr + 4);
        TaggedValue typeArgs = TaggedValueDecoder.compressed(readU32(addr + 8), heapBase);
        int length = readU32(addr + 12) >> 1;
        int capacity = (size - HEADER_ARRAYS) / 4;
        boolean truncated = false;
        if (length < 0 || length > capacity) {
            truncated = true;
            length = Math.max(0, Math.min(length, capacity));
        }
        List<DartObject> elements = new ArrayList<>(length);
        byte[] raw = length > 0 ? backend.mem_read(addr + HEADER_ARRAYS, length * 4) : new byte[0];
        for (int i = 0; i < length; i++) {
            int v = (raw[i * 4] & 0xFF) | (raw[i * 4 + 1] & 0xFF) << 8
                    | (raw[i * 4 + 2] & 0xFF) << 16 | (raw[i * 4 + 3] & 0xFF) << 24;
            elements.add(decodeCompressed(v, depth + 1));
        }
        return new DartArray(addr, cid, size, hashOrSmi, typeArgs, length, elements, truncated);
    }

    private DartObject decodeClosure(long addr, int cid, int size, int depth) {
        List<TaggedValue> slots = scanSlots(addr, size, 4);
        DartObject function = null;
        int idx = -1;
        for (int i = 0; i < slots.size(); i++) {
            TaggedValue v = slots.get(i);
            if (v.kind == TaggedValue.Kind.HEAP_OBJECT && known.containsKey(v.addr)) {
                int c = (readU32(v.addr) >>> 12) & 0xFFFFF;
                if (c == ClassIds.FUNCTION) {
                    function = decodeAt(v.addr, depth + 1);
                    idx = i;
                    break;
                }
            }
        }
        return new DartClosure(addr, cid, size, slots, function, idx);
    }

    private List<TaggedValue> scanSlots(long addr, int size, int from) {
        List<TaggedValue> out = new ArrayList<>();
        for (int off = from; off + 4 <= size; off += 4) {
            out.add(TaggedValueDecoder.compressed(readU32(addr + off), heapBase));
        }
        return out;
    }
}
