package com.faee.unidbg.debug;

import com.faee.unidbg.dart.decode.DartObjectDecoder;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.WriteHook;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;

/**
 * 内存查看（步骤 19）：十六进制/ASCII 展示、Dart 对象解析、读/写跟踪、执行前后比较。
 */
public final class MemoryViewer {
    /** 一次被跟踪的内存访问。 */
    public static final class Access {
        public final boolean write;
        public final long addr;
        public final int size;
        public final long value;
        public final long pc;

        Access(boolean write, long addr, int size, long value, long pc) {
            this.write = write; this.addr = addr; this.size = size; this.value = value; this.pc = pc;
        }

        @Override
        public String toString() {
            return String.format("%s addr=0x%x size=%d value=0x%x pc=0x%x",
                    write ? "W" : "R", addr, size, value, pc);
        }
    }

    private final Backend backend;
    private Function<Long, String> annotator;
    private final List<Access> accesses = new ArrayList<>();
    private UnHook readUnHook;
    private UnHook writeUnHook;

    public MemoryViewer(Backend backend) {
        this.backend = backend;
    }

    public MemoryViewer annotator(Function<Long, String> annotator) {
        this.annotator = annotator;
        return this;
    }

    public byte[] read(long addr, int len) {
        return backend.mem_read(addr, len);
    }

    public void write(long addr, byte[] data) {
        backend.mem_write(addr, data);
    }

    /** 十六进制 + ASCII 视图，每行 16 字节。 */
    public String hexdump(long addr, int len) {
        byte[] d = read(addr, len);
        StringBuilder sb = new StringBuilder();
        for (int off = 0; off < len; off += 16) {
            sb.append(String.format("0x%012x  ", addr + off));
            int n = Math.min(16, len - off);
            for (int i = 0; i < 16; i++) {
                sb.append(i < n ? String.format("%02x ", d[off + i] & 0xFF) : "   ");
                if (i == 7) {
                    sb.append(' ');
                }
            }
            sb.append(" |");
            for (int i = 0; i < n; i++) {
                int c = d[off + i] & 0xFF;
                sb.append(c >= 0x20 && c < 0x7F ? (char) c : '.');
            }
            sb.append('|');
            if (annotator != null) {
                sb.append(annotator.apply(addr + off));
            }
            sb.append('\n');
        }
        return sb.toString();
    }

    /** 比较 addr 处当前内存与 before，返回发生变化的字节偏移。 */
    public List<Integer> diff(long addr, byte[] before) {
        byte[] now = read(addr, before.length);
        List<Integer> changed = new ArrayList<>();
        for (int i = 0; i < before.length; i++) {
            if (now[i] != before[i]) {
                changed.add(i);
            }
        }
        return changed;
    }

    /** 用 Dart 对象解码器解析一个堆对象（addr 为已去 tag 的对象地址）。 */
    public String dartObject(DartObjectDecoder decoder, long addr) {
        return decoder.decodeAt(addr).toJson();
    }

    // ------------------------------------------------------------ 读/写跟踪

    public synchronized List<Access> accesses() {
        return new ArrayList<>(accesses);
    }

    public synchronized void clearAccesses() {
        accesses.clear();
    }

    /** 开始跟踪 [min, max) 的读访问。 */
    public void trackReads(long min, long max) {
        removeReadHook();
        ReadHook h = new ReadHook() {
            @Override
            public void hook(Backend b, long address, int size, Object user) {
                record(false, address, size, 0);
            }

            @Override
            public void onAttach(UnHook unHook) {
                readUnHook = unHook;
            }

            @Override
            public void detach() {
            }
        };
        backend.hook_add_new(h, min, max - 1, null);
    }

    /** 开始跟踪 [min, max) 的写访问。 */
    public void trackWrites(long min, long max) {
        removeWriteHook();
        WriteHook h = new WriteHook() {
            @Override
            public void hook(Backend b, long address, int size, long value, Object user) {
                record(true, address, size, value);
            }

            @Override
            public void onAttach(UnHook unHook) {
                writeUnHook = unHook;
            }

            @Override
            public void detach() {
            }
        };
        backend.hook_add_new(h, min, max - 1, null);
    }

    public void removeReadHook() {
        if (readUnHook != null) {
            readUnHook.unhook();
            readUnHook = null;
        }
    }

    public void removeWriteHook() {
        if (writeUnHook != null) {
            writeUnHook.unhook();
            writeUnHook = null;
        }
    }

    public void stopTracking() {
        removeReadHook();
        removeWriteHook();
    }

    private synchronized void record(boolean write, long addr, int size, long value) {
        accesses.add(new Access(write, addr, size, value,
                com.faee.unidbg.arm.Arm64Regs.readPc(backend)));
    }

    /** 便于断言的辅助：是否记录到某地址的访问。 */
    public boolean sawAccess(boolean write, long addr) {
        for (Access a : accesses()) {
            if (a.write == write && a.addr == addr) {
                return true;
            }
        }
        return false;
    }

    public static String hex(byte[] d) {
        StringBuilder sb = new StringBuilder();
        for (byte b : d) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public static boolean eq(byte[] a, byte[] b) {
        return Arrays.equals(a, b);
    }
}
