package com.faee.unidbg.vm;

import com.github.unidbg.arm.backend.Backend;

/**
 * U11 诊断 hook：在 SVC 层捕获 write / writev 的输出 buffer，只读、不改执行语义。
 *
 * 动机：Dart 在 exit_group(1) 之前通常把 FATAL / CHECK 失败信息写到 stderr。
 * 捕获这段内容可以直接定位真正失败的 CHECK，而不用猜 TLS / 线程 / 信号。
 *
 * 关键点（用户特别强调）：
 *  - write(fd, buf, count): x0=fd, x1=buf, x2=count
 *  - writev(fd, iov, iovcnt): x0=fd, x1=iov 数组地址, x2=iovcnt
 *    ARM64 LP64 下 struct iovec = { void* iov_base (8B); size_t iov_len (8B); }
 *    必须按 64 位小端解析 iov_base，避免再次出现参数解码错误。
 *
 * 纪律：本类只读内存；任何读取失败都返回 CAPTURE_ERR 描述，不抛异常、不中断执行。
 */
public final class WriteTraceHook {

    /** ARM64 Linux syscall 号（由 Unidbg 0.9.9 ARM64SyscallHandler tableswitch 核实）。 */
    public static final long SYS_WRITE = 64;
    public static final long SYS_WRITEV = 66;

    /** 单段最多读取字节，防止异常 count 引起超大读取。 */
    private static final int MAX_BYTES = 4096;
    /** LP64 iovec 大小：base(8) + len(8)。 */
    private static final int IOVEC_SIZE = 16;
    /** 最多解析的 iovec 段数。 */
    private static final int MAX_IOV = 64;

    private WriteTraceHook() {
    }

    public static boolean isWriteSyscall(long nr) {
        return nr == SYS_WRITE || nr == SYS_WRITEV;
    }

    /**
     * 捕获一次 write/writev。调用时 SVC hook 的寄存器仍是 syscall 参数。
     *
     * @param b  backend
     * @param nr syscall 号（64 或 66）
     * @param pc 调用点 PC（由调用方读取后传入，避免在捕获内部再读寄存器）
     * @return 可读描述；失败返回含 CAPTURE_ERR 的描述
     */
    public static String capture(Backend b, long nr, long pc) {
        String tag = nr == SYS_WRITE ? "WRITE" : "WRITEV";
        try {
            long fd = reg(b, 0);
            long p1 = reg(b, 1);
            long p2 = reg(b, 2);
            StringBuilder sb = new StringBuilder();
            sb.append(String.format("%s#pc=0x%x fd=%d ", tag, pc, fd));
            if (nr == SYS_WRITE) {
                long count = p2;
                int take = (int) Math.min(Math.max(count, 0), MAX_BYTES);
                byte[] data = take > 0 ? b.mem_read(p1, take) : new byte[0];
                sb.append(String.format("buf=0x%x len=%d data=[%s]", p1, count, render(data)));
            } else {
                int iovcnt = (int) Math.min(Math.max(p2, 0), MAX_IOV);
                byte[] iov = iovcnt > 0 ? b.mem_read(p1, (long) iovcnt * IOVEC_SIZE) : new byte[0];
                sb.append(String.format("iov=0x%x iovcnt=%d ", p1, p2));
                for (int i = 0; i < iovcnt; i++) {
                    long base = readU64LE(iov, i * IOVEC_SIZE);
                    long len = readU64LE(iov, i * IOVEC_SIZE + 8);
                    int take = (int) Math.min(Math.max(len, 0), MAX_BYTES);
                    byte[] data = take > 0 ? b.mem_read(base, take) : new byte[0];
                    sb.append(String.format("iov[%d] base=0x%x len=%d data=[%s] ",
                            i, base, len, render(data)));
                }
            }
            return sb.toString();
        } catch (Throwable t) {
            return String.format("%s#pc=0x%x CAPTURE_ERR %s: %s",
                    tag, pc, t.getClass().getSimpleName(), t.getMessage());
        }
    }

    private static long reg(Backend b, int index) {
        Number v = b.reg_read(unicorn.Arm64Const.UC_ARM64_REG_X0 + index);
        return v == null ? 0 : v.longValue();
    }

    /** 64 位小端解析，iov_base 可能是高位地址（如 0xe4ff...），必须按 u64 读。 */
    static long readU64LE(byte[] a, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) {
            v |= ((long) (a[off + i] & 0xff)) << (8 * i);
        }
        return v;
    }

    /** 把 buffer 渲染成可读 ASCII；非打印字符转 \xNN。 */
    private static String render(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (byte bb : data) {
            int c = bb & 0xff;
            if (c == '\n') {
                sb.append("\\n");
            } else if (c == '\r') {
                sb.append("\\r");
            } else if (c == '\t') {
                sb.append("\\t");
            } else if (c >= 0x20 && c < 0x7f) {
                sb.append((char) c);
            } else {
                sb.append(String.format("\\x%02x", c));
            }
        }
        return sb.toString();
    }
}
