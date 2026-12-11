![FAEE — Flutter AOT 独立执行与动态调试框架](flutter-aot-inspector/docs/assets/logo.svg)

> **语言 / Language**: 简体中文 | [English](README.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-arm64--v8a-lightgrey)
![Java](https://img.shields.io/badge/Java-17%2B-blue)

# FAEE

Flutter / Dart AOT 独立执行与动态调试框架。借鉴 unidbg 的用法：在 Unicorn 里加载 `libflutter.so` + `libapp.so`，初始化 Dart VM，按名字调用 AOT 函数并传参，像调试 Native SO 一样下断点、看寄存器和内存。**不需要启动 App、不需要真机、不需要 dump 或现场录制。**

## 能做什么

- **脱机起 VM**：输入只要 `vm.json` + 两个 SO，纯 Unicorn 执行，无设备依赖
- **按名带参调函数**：`identityHashCode 3 → 34803`、`7 → 81207`，参数敏感、结果可与真机对照
- **断点 / 单步 / 寄存器 / 内存**：把 Dart AOT 函数连同现场摆到调试器面前
- **版本覆盖**：VM 初始化跑通 Dart 3.5–3.14；3.12 的 72GB 堆、3.13 的 v11 结构与合并快照均已适配

## 快速开始

```bash
cd faee-unidbg
mvn -q clean compile
mvn -q compile exec:java \
  -Dexec.mainClass=com.faee.unidbg.FaeeDemo \
  -Dexec.args="<vm.json> <libflutter.so> <libapp.so> identityHashCode 3"
```

输出 `INVOKE-PASS` 才是真成功；调用失败会原样打印错误并非零退出。不写库前缀默认 `dart:core`；其他库用 `library::function`，例如 `dart:math::max 3 7`。按 params 版本自动选路径：v11+ 走顶层带参 `Dart_Invoke`，≤v10 走堆 Closure。

`vm.json` 和两个 SO 由上游工具从 APK 自动生成（纯静态，不连设备）：

```bash
python scripts/one_click.py <app.apk> --profile-id <id> --app-name <name> --app-version <ver>
```

## 写自己的 Java 类

和 unidbg 的 `new AndroidEmulatorBuilder()` → `loadLibrary()` → `findSymbol()` → `call` 对位：

```java
VmOffsets off = VmOffsets.load(Paths.get("myapp.vm.json"));
try (FaeeEmulator faee = new FaeeEmulator("com.my.app", true)) {
    DartVmRuntime rt = new DartVmRuntime(faee, off,
            Paths.get("libflutter.so"), Paths.get("libapp.so"), true, false);
    rt.verifyBinaries();
    rt.loadLibraries();
    if (!rt.verifyInitFingerprint()) throw new IllegalStateException("SO 与 profile 不匹配");
    rt.patchFlags();
    if (!rt.callDartInitialize(2_000_000).passed) throw new IllegalStateException("关卡 A 未过");

    DartVmRuntime.InvokeResult r = rt.invokeTopLevelWithArgs("dart:core", "identityHashCode", 3);
    System.out.println(r);  // 34803
}
```

Maven 标准结构，不用改 `pom.xml`。一次性试验放 `faee-unidbg/src/test/java/com/faee/unidbg/test/`（跑 `mvn -q test -Dtest=类名`），长期复用的类放 `faee-unidbg/src/main/java/com/faee/unidbg/`（和 `FaeeDemo.java` 并列）。现成模板：`U11ArgInvokeTest.java`、`FaeeDemo.java`。

两种调用 API：

| API | 用途 | 前提 |
|---|---|---|
| `invokeClosureWithArgs(nameSubstr, args...)` | 按名字子串找堆内 Closure，带参调用 | 函数未被 tree-shake（≤3.12） |
| `invokeTopLevelWithArgs(libraryUrl, name, args...)` | 官方 `Dart_Invoke` 顶层带参（3.13+ 推荐） | 顶层函数未被 tree-shake；参数支持 Number/String |

调试用 `new FaeeDebugger(backend, breakpointManager, annotator)`，支持 `run` / `resume` / `stepInto` / `stepOver` / `runUntil`，断点命中后可 `formatRegisters()` 和 `MemoryViewer.hexdump()`。完整示例见 [`faee-unidbg/DEMO.md`](faee-unidbg/DEMO.md)。

## 能力边界

1. **函数级受快照限制**：被 tree-shake 掉的函数找不到 Closure，调用会如实失败。
2. **调试需要入口地址**：entry/inner vaddr 来自静态分析或真机快照，不是给个函数名就自动定位。
3. **返回值尚未完全对象化**：`raw=[null]` 表示原始对象槽没还原，能拿到的是 `toString` 与参数敏感性。
4. **换版本要重 profile**：Dart 版本一变，符号偏移、结构体、堆布局都变，需重新 `profile-build`（自动、无需真机）。
5. **不覆盖 JIT / 复杂现场**：含 JIT 的长函数、复杂对象现场仍需适配或真机采集。

## 仓库结构

- `faee-unidbg/` — 本文主体：脱机执行与调试 Maven 工程，用法见 [`DEMO.md`](faee-unidbg/DEMO.md)
- `scripts/one_click.py` — APK → profile → vm.json 上游准备
- `flutter-aot-inspector/` — 另一条线：真机 adb 的对象发现 / 语义验证 CLI，见[其 README](flutter-aot-inspector/README.md)
- `docs/` — 验证与边界文档

文章《一次 unidbg 的 Dart 运行研究记录》对应的实现即 `faee-unidbg/`。

## 许可与致谢

FAEE 采用 [MIT 许可证](LICENSE)。

`faee-unidbg` 通过 Maven 依赖 [unidbg](https://github.com/zhkl0228/unidbg) 0.9.9 并调用其公开 API，本仓库未复制或修改 unidbg 源码。unidbg 采用 **Apache License 2.0**，详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

FAEE 是独立项目，与 unidbg 官方无关联，也未获其背书。包名 `com.faee.unidbg` 及对 unidbg API 的引用仅用于说明该依赖关系，不代表官方身份。
