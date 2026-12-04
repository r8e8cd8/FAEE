package com.faee.unidbg.dart.decode;

/** 一个 Dart tagged 值的解码结果：Smi、堆对象指针，或非法值。 */
public final class TaggedValue {
    public enum Kind { SMI, HEAP_OBJECT, INVALID }

    public final Kind kind;
    public final long raw;
    public final long smi;    // kind == SMI
    public final long addr;   // kind == HEAP_OBJECT：已去 tag 的对象地址
    public final String reason; // kind == INVALID

    private TaggedValue(Kind kind, long raw, long smi, long addr, String reason) {
        this.kind = kind; this.raw = raw; this.smi = smi; this.addr = addr; this.reason = reason;
    }

    public static TaggedValue smi(long raw, long value) {
        return new TaggedValue(Kind.SMI, raw, value, 0, null);
    }

    public static TaggedValue heap(long raw, long addr) {
        return new TaggedValue(Kind.HEAP_OBJECT, raw, 0, addr, null);
    }

    public static TaggedValue invalid(long raw, String reason) {
        return new TaggedValue(Kind.INVALID, raw, 0, 0, reason);
    }

    @Override
    public String toString() {
        switch (kind) {
            case SMI: return "Smi(" + smi + ")";
            case HEAP_OBJECT: return String.format("Heap(0x%x)", addr);
            default: return String.format("Invalid(0x%x: %s)", raw, reason);
        }
    }
}
