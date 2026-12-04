# U2 验收报告 — 加载 Flutter SO（2026-12-04）

## 验收结果

| 项 | 结果 | 证据 |
| --- | --- | --- |
| 提取 LocalSend arm64 APK 的 `libflutter.so` / `libapp.so` | ✅ | E1 产物：`extract/elf/`（11.3MB / 14.8MB，ELF64 AArch64） |
| 静态 ELF 审计（Header/Program Header/dynsym/reloc/DT_NEEDED） | ✅ | `scripts/u2_inspect_elf.py` → `unicorn_poc/u2_out/u2_elf_report.json` |
| Unidbg 原生 ELF loader 加载 `libflutter.so` | ✅ | `FlutterSoLoadTest.testLoadLibFlutter`：base=0x12000000 size=0xb00000 |
| 加载 `libapp.so` | ✅ | base=0x12e40000 size=0xe30000；`_kDartIsolateSnapshotInstructions` / `_kDartVmSnapshotInstructions` 符号可达 |
| 记录基址与映射区间、无重叠 | ✅ | `testLoadBothAndRecordLayout`：libflutter=[0x12000000,0x12b00000) libapp=[0x12e40000,0x13c70000) |
| 代码段可读 | ✅ | `testLoadLibApp` 读取 isolate instructions 前 16 字节非全 0 |
| 依赖问题透明可追踪 | ✅ | `unicorn_poc/u2_out/u2_dependency_report.md`（481 导入符号分类） |
| 测试重复运行 | ✅ | `mvn test -Dtest=FlutterSoLoadTest` → `Tests run: 3, Failures: 0, Errors: 0`（`faee-unidbg/logs/u2_load.log`） |

**⚠️ 重要声明：加载成功 ≠ Dart VM 已初始化。** 本阶段未调用任何 Dart VM 入口，snapshot 数据仅是被映射进内存。

## 静态审计要点

- `libapp.so`：**0 导入符号、0 重定位、无 DT_NEEDED** → 完全自包含，直接映射即可，无需任何 Stub。导出四个 Dart 快照符号（VM/Isolate × Data/Instructions）。
- `libflutter.so`：3 个 LOAD 段（RX 10.9MB / RW 363KB / RW 88KB）、DT_NEEDED 8 个系统库、481 导入、32,157 + 369 重定位。

## 依赖清单（libflutter.so 481 导入符号）

| 分类 | 数量 | 处理策略（U4 步骤 13 时逐项落地） |
| --- | --- | --- |
| GL（egl*/gl*） | 126 | 仅初始化/渲染路径使用，函数执行阶段不应触达 → 未实现则明确报错 |
| 其他 | 276 | 待逐步盘点（多为 libc/android 运行时） |
| pthread | 40 | Unidbg AndroidResolver 已提供线程桩 |
| Android 框架（AAsset/ALooper/…） | 24 | 受控 Stub，标记调用 |
| libc 核心内存/字符串 | 13 | Unidbg 已提供真实实现（malloc/mmap/…） |
| liblog | 3 | 受控 Stub，记录日志调用 |
| JNI（Java_*） | 0 | 无 JNI 回调导出，暂无需实现 |

系统依赖库解析情况（运行时验证）：libc.so、libc++.so、libdl.so、libm.so、liblog.so 由 AndroidResolver(23) 自动提供并成功加载；libandroid/libEGL/libGLESv2/libjnigraphics 未显式加载但加载流程通过（链接期未强制解析全部符号，U4 调用时按符号逐个处理）。

## 交付物

- `faee-unidbg/src/test/java/com/faee/unidbg/test/FlutterSoLoadTest.java`（3 测试）
- `scripts/u2_inspect_elf.py`（静态审计，只读）
- `unicorn_poc/u2_out/u2_elf_report.json`、`u2_dependency_report.md`
- `faee-unidbg/logs/u2_load.log`

## 下一步

**U3：接入现有 FAEE Dump** —— 步骤 7 统一 Dump 格式（复用 `e25.snapshot/v1` + `e26.objectgraph/v1`），步骤 8 内存映射器（原始⇄模拟地址映射 + Tagged 指针识别），步骤 9 Dart 对象解码器。这是整个项目最大的技术关口，注意 U3 铁律：不得无差别改内存值、不得与已加载 SO 重复映射代码段（本报告已记录 Unidbg 侧基址，供布局设计使用）。
