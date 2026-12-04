package com.faee.unidbg.dart.decode;

/** Dart tagged 值解码。压缩指针布局（Dart 3.x, compressed-pointers）：
 *  低 bit 0 => Smi（32 位有符号值 >> 1）；低 bit 1 => 堆对象，地址 = heapBase + (raw & ~1)。 */
public final class TaggedValueDecoder {

    private TaggedValueDecoder() {
    }

    /** 解码对象体内 / 寄存器中的 32 位压缩 tagged 值。 */
    public static TaggedValue compressed(int raw, long heapBase) {
        long r = Integer.toUnsignedLong(raw);
        if ((raw & 1) == 0) {
            return TaggedValue.smi(r, raw >> 1);
        }
        return TaggedValue.heap(r, heapBase + (r & ~1L));
    }

    /** 解码 64 位完整 tagged 值（如 ObjectPool 槽、寄存器里的指针）。 */
    public static TaggedValue full(long raw, long heapBase, long heapSpan) {
        if ((raw & 1) == 0) {
            return TaggedValue.smi(raw, raw >> 1);
        }
        long addr = raw & ~1L;
        if (addr < heapBase || addr >= heapBase + heapSpan) {
            return TaggedValue.invalid(raw, String.format("堆指针 0x%x 不在 heap 范围内", addr));
        }
        return TaggedValue.heap(raw, addr);
    }

    /** 判断 64 位 tagged 值是否落在 heap 范围内的堆对象（用于统计 PP 槽引用去向）。 */
    public static boolean isHeapRef(long raw, long heapBase, long heapSpan) {
        return (raw & 1) == 1 && (raw & ~1L) >= heapBase && (raw & ~1L) < heapBase + heapSpan;
    }
}
