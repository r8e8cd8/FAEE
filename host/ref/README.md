# host/ref — 参考源码与证据副本

本目录保存项目在验证过程中引用过的 Dart SDK / Flutter Engine 源码片段与相关工件，用途是**证据溯源**：报告中提到的偏移、结构体布局、flag 地址都能在这里找到对应版本的原始出处。

## 来源与许可

- 这些 `.cc` / `.h` / `.dart` 文件来自 Dart SDK 与 Flutter Engine（主要对应 Dart 3.11.5，少量对应 3.10.8 / 3.13 / 3.14）。
- 每个源文件头部保留了原始的版权声明：`Copyright (c) 2012, the Dart project authors`，采用 **BSD-style license**。
- 本项目不声称对这些文件拥有版权；再分发时以原始文件头声明为准。完整条款见 Dart SDK 发行版中的 `LICENSE` 文件。
- 文件名中的版本号（如 `object_3115.cc`、`dart_api_3.11.5.h`）表示其对应的 Dart 版本。

## 构建依赖

- `dart_api_3.11.5.h` 是 `host/faee_host/build.sh` 的实际构建依赖（构建时复制到 `host/faee_host/`），不可删除。

## 引用说明

- `scripts/e2_make_report.py`、`scripts/e2bc_make_report.py`、`scripts/dart_snapshot_version.py` 中的路径引用这些文件作为证据出处。
- C 源码与 LLDB 脚本中出现的 `host/ref/...` 注释为溯源说明，不是运行时依赖。
- `libflutter_symbols.so`、`symbols_android-arm64-release.zip` 等二进制不入库，可从官方符号包重新获取。
