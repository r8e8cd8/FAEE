from __future__ import annotations
import struct, subprocess, sys, os

SO = "libflutter.so"
CLANG = r"D:/androidsdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android24-clang.cmd"
OBJDUMP = r"D:/androidsdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-objdump.exe"

data = open(SO, 'rb').read()
e_phoff = struct.unpack_from('<Q', data, 0x20)[0]
e_phentsize = struct.unpack_from('<H', data, 0x36)[0]
e_phnum = struct.unpack_from('<H', data, 0x38)[0]
segs = []
for i in range(e_phnum):
    o = e_phoff + i * e_phentsize
    p_type, _ = struct.unpack_from('<II', data, o)
    p_offset, p_vaddr, _, p_filesz, _ = struct.unpack_from('<QQQQQ', data, o + 8)
    if p_type == 1:
        segs.append((p_vaddr, p_offset, p_filesz))


def v2f(v):
    for va, off, sz in segs:
        if va <= v < va + sz:
            return off + (v - va)
    return None


def dis(vaddr, length, label):
    f = v2f(vaddr)
    if f is None:
        print(label + ": vaddr not in file")
        return
    raw = data[f:f + length]
    lines = ['.text', '.globl _s', '_s:']
    for i in range(0, len(raw) - 3, 4):
        lines.append('.inst 0x%08x' % struct.unpack_from('<I', raw, i)[0])
    open('_t.s', 'w').write('\n'.join(lines) + '\n')
    subprocess.run([CLANG, '--target=aarch64-linux-android24', '-c', '_t.s', '-o', '_t.o'],
                   capture_output=True)
    r = subprocess.run([OBJDUMP, '-d', '_t.o'], capture_output=True, text=True)
    print('=== ' + label + ' @ vaddr 0x%x ===' % vaddr)
    for line in r.stdout.splitlines():
        ls = line.strip()
        if not ls or ':' not in ls:
            continue
        parts = ls.split(':', 1)
        head = parts[0].strip()
        if not head:
            continue
        try:
            off = int(head, 16)
        except ValueError:
            continue
        print('  0x%08x: %s' % (vaddr + off, parts[1].strip()))


for arg in sys.argv[1:]:
    v, ln, lb = arg.rsplit(':', 2)
    dis(int(v, 16), int(ln, 16), lb)
