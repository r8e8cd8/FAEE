#!/bin/bash
# FAEE 宿主编译脚本（Windows Git Bash / NDK r28.2）
# 用法: bash build.sh
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
NDK="${NDK_DIR:-D:/androidsdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin}"
CLANG="$NDK/aarch64-linux-android24-clang"

export MSYS2_ARG_CONV_EXCL='*'
cp "$HERE/../ref/dart_api_3.11.5.h" "$HERE/dart_api_3.11.5.h"

echo "[build] compiler: $CLANG"
"$CLANG" --target=aarch64-linux-android24 -O2 -fPIE -pie \
    -o "$HERE/faee_host" "$HERE/faee_host.c"
echo "[build] OK -> $HERE/faee_host"
python -c "
import os,struct
p='$HERE/faee_host'
d=open(p,'rb').read(20)
print('[build] size=%d ELF=%s class=%d machine=0x%x' % (
    os.path.getsize(p), d[:4].hex(), d[4], struct.unpack_from('<H',d,18)[0]))
"
