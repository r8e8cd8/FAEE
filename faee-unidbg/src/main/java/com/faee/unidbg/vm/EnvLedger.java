package com.faee.unidbg.vm;

import java.util.ArrayList;
import java.util.List;

/**
 * U11 VM 模式补环境账本。
 *
 * 铁律：VM 自初始化过程中每一笔对环境的人为改动都要记账 —— 打了哪个标志位、
 * 补了哪页内存、补了哪个符号、补了哪个 syscall。带账本的结果永不标 clean；
 * 只有账本为空、或全部条目属于「已知且已记录」白名单时，调用方才可能标 clean。
 *
 * 与快照路线的 EnvSupplement 分开：这里记账的是 VM 初始化期的环境补充，
 * 不是执行期缺页补页。两者互不混用。
 */
public final class EnvLedger {

    /** 补环境类别。 */
    public enum Kind {
        FLAG,          // 改 Dart flag（initialized_ / precompiled_mode / interpret_irregexp）
        MEMORY_MAP,    // 主动映射页（entropy 桩、RWX 页等）
        MEMORY_PATCH,  // 写内存（BSS DLRT 槽、快照头等）
        SYMBOL_STUB,   // 补符号/函数桩
        SYSCALL,       // 补 syscall / IOResolver（getauxval、/proc/self/maps 等）
        TLS,           // 补 __emutls
        CLOCK,         // 时间/随机数源
        OTHER
    }

    /** 一笔补环境记录。 */
    public static final class Entry {
        public final Kind kind;
        public final String what;
        public final String detail;
        public final long pc;
        public final boolean known;   // 是否属于「已知且已记录」白名单

        Entry(Kind kind, String what, String detail, long pc, boolean known) {
            this.kind = kind;
            this.what = what;
            this.detail = detail;
            this.pc = pc;
            this.known = known;
        }

        @Override
        public String toString() {
            return String.format("[%s] %s | %s | pc=0x%x | %s",
                    kind, what, detail, pc, known ? "已知" : "非预期");
        }
    }

    private final List<Entry> entries = new ArrayList<>();

    public synchronized void flag(String what, String detail) {
        add(Kind.FLAG, what, detail, 0L, true);   // flag 补丁是蓝本明示的已知操作
    }

    public synchronized void memoryMap(String what, String detail, long pc) {
        add(Kind.MEMORY_MAP, what, detail, pc, false);
    }

    public synchronized void memoryPatch(String what, String detail, boolean known) {
        add(Kind.MEMORY_PATCH, what, detail, 0L, known);
    }

    public synchronized void symbolStub(String what, String detail) {
        add(Kind.SYMBOL_STUB, what, detail, 0L, false);
    }

    public synchronized void syscall(String what, String detail, long pc) {
        add(Kind.SYSCALL, what, detail, pc, false);
    }

    public synchronized void tls(String what, String detail) {
        add(Kind.TLS, what, detail, 0L, false);
    }

    public synchronized void other(String what, String detail) {
        add(Kind.OTHER, what, detail, 0L, false);
    }

    private void add(Kind kind, String what, String detail, long pc, boolean known) {
        entries.add(new Entry(kind, what, detail, pc, known));
    }

    public synchronized List<Entry> entries() {
        return new ArrayList<>(entries);
    }

    public synchronized boolean isEmpty() {
        return entries.isEmpty();
    }

    public synchronized int count() {
        return entries.size();
    }

    /** 带任何补环境记录都不算 clean。 */
    public synchronized boolean isClean() {
        return entries.isEmpty();
    }

    /** 有非预期补环境（白名单外）时返回 true —— 这类结果必须如实披露。 */
    public synchronized boolean hasUnexpected() {
        for (Entry e : entries) {
            if (!e.known) {
                return true;
            }
        }
        return false;
    }

    public synchronized void clear() {
        entries.clear();
    }

    public synchronized String report() {
        StringBuilder sb = new StringBuilder();
        sb.append("补环境账本 ").append(entries.size()).append(" 笔；clean=").append(isClean())
                .append("；含非预期=").append(hasUnexpected()).append('\n');
        for (Entry e : entries) {
            sb.append("  ").append(e).append('\n');
        }
        return sb.toString();
    }
}
