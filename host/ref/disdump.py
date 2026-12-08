from __future__ import annotations
import subprocess, sys

CLANG = r"D:/androidsdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android24-clang.cmd"
OBJDUMP = r"D:/androidsdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-objdump.exe"


def dis(words, base_label):
    lines = ['.text', '.globl _s', '_s:'] + ['.inst 0x%s' % w for w in words]
    open('_d.s', 'w').write('\n'.join(lines) + '\n')
    subprocess.run([CLANG, '--target=aarch64-linux-android24', '-c', '_d.s', '-o', '_d.o'],
                   capture_output=True)
    r = subprocess.run([OBJDUMP, '-d', '_d.o'], capture_output=True, text=True)
    print('=== %s ===' % base_label)
    for line in r.stdout.splitlines():
        s = line.strip()
        if ':' not in s:
            continue
        head, rest = s.split(':', 1)
        try:
            int(head.strip(), 16)
        except ValueError:
            continue
        print('  ' + rest.strip())


def hexdump_words(text):
    """从 'HHHHHHHH HHHHHHHH' 形式提取 32-bit 指令字"""
    out = []
    h = text.replace(' ', '').replace('\n', '')
    for i in range(0, len(h) - 7, 8):
        out.append(h[i:i + 8])
    return out


if __name__ == '__main__':
    # 真机 crash_full.txt 中的三段
    pc_region = """7100085f d1001022 7100105f 5400006b
f9402750 5400002a 54000809 eb1001ff
93417c24 b8407001 f81f83a4 aa0403e3"""
    callee_region = """d65f03c0 a8c179fd 17ffffec 94031712
aa0f03fd a9bf79fd aa0203e0 d100e1ef
b8413081 f81f03a2 7100085f d1001022
7100105f 5400006b f9402750 5400002a
54000809 eb1001ff 93417c24 b8407001
f81f83a4 aa0403e3"""
    caller_region = """aa0003e1 940cdd58 9400000f f81f83a0
9400000a f81f03a0 b8007001 f85f83a1
b800b001 f85f03a1 a8c179fd aa1d03ef
941c9374 d65f03c0 d28e2382 17ffffc1
141c8ecd f2a00502 aa0f03fd a9bf79fd
aa0103e2 d10061ef eb1001ff f9402750
f9479761 54000549 94197c56 f9412764
91409361 aa0003e2 941980c0 f941c421
8b1c8021 b8407001 d34c7c00 f85ff020"""

    dis(hexdump_words(callee_region), 'callee @0x786dff5a00 (crash callee, bl target)')
    print()
    dis(hexdump_words(caller_region), 'caller @0x786d99684c (fingerprintToIcons body, lr-0x70)')
