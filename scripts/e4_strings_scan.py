from __future__ import annotations
# FAEE E4 准备 —— 从 libapp.so 字符串池提取候选 Dart 函数名（零成本替代 blutter）
import re, sys, collections

data = open('extract/elf/libapp.so', 'rb').read()

# Dart AOT 快照中字符串以 Latin-1/UTF-8 形式内嵌；提取可打印标识符样串
strs = re.findall(rb'[A-Za-z_][A-Za-z0-9_$<>]{3,80}', data)
cands = collections.Counter(s.decode('latin-1') for s in strs)
print('总不同串数:', len(cands))

# 1) localsend 业务特征串
ls = sorted(k for k in cands if 'localsend' in k.lower())
print('\n=== 含 localsend 的串 (%d) ===' % len(ls))
for k in ls[:40]:
    print(' ', k)

# 2) 典型顶层函数名候选（LocalSend 场景常见操作）
interesting = ['send', 'receive', 'discover', 'register', 'favorite', 'settings',
               'init', 'main', 'select', 'transfer', 'encrypt', 'decrypt', 'hash']
print('\n=== 常见动词类候选（前 60 个）===')
n = 0
for k in sorted(cands):
    if any(k.lower().startswith(w) for w in interesting) and len(k) >= 5:
        print(' ', k, '(x%d)' % cands[k])
        n += 1
        if n >= 60:
            break

# 3) 类名样串（PascalCase）
classes = sorted({k for k in cands if re.fullmatch(r'[A-Z][A-Za-z0-9]{3,40}', k)})
print('\n=== PascalCase 类名样串 (%d，前 60) ===' % len(classes))
for k in classes[:60]:
    print(' ', k)
