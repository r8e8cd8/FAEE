#!/bin/bash
# FAEE 真机部署 + 运行脚本（Windows Git Bash）
#
# 前置：手机开启 USB 调试、adb devices 能看到设备。
# 用法：
#   bash deploy_and_run.sh e3                    # E3-4 + E3-5：runnable + 元数据探测
#   bash deploy_and_run.sh e4                    # E4：Dart_Invoke dart:core 纯函数（默认候选）
#   bash deploy_and_run.sh e4 dart:core identical 7 7   # E4：指定 库 函数 参数1 参数2
#
# 只做 adb push + chmod + 运行，不启动 App、不修改系统、不改 APK。
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
PKG="$HERE/../deploy_final"
ADB="${ADB:-D:/androidsdk/platform-tools/adb.exe}"
REMOTE="/data/local/tmp/faee"

STAGE="${1:-e3}"
shift || true

echo "[deploy] stage=$STAGE  remote=$REMOTE"
"$ADB" devices

echo "[deploy] mkdir $REMOTE"
"$ADB" shell "mkdir -p $REMOTE"

echo "[deploy] push faee_host / libflutter.so / libapp.so"
"$ADB" push "$PKG/faee_host"        "$REMOTE/faee_host"
"$ADB" push "$PKG/libflutter.so"    "$REMOTE/libflutter.so"
"$ADB" push "$PKG/libapp.so"        "$REMOTE/libapp.so"

echo "[deploy] chmod 755"
"$ADB" shell "chmod 755 $REMOTE/faee_host"

echo "[run] faee_host $REMOTE $STAGE $*"
"$ADB" shell "$REMOTE/faee_host $REMOTE $STAGE $*"

echo "[done] 退出码 $? —— 请对照实验记录的 PASS 标准判断。"
