# FAEE Java 使用入门

FAEE 是一个标准 Java / Maven 项目，用法和 unidbg 一致：**编译、跑示例、写自己的 Java 类**。
命令行 `one_click.py` 只是上游准备工具，不是主入口（见文末）。

## 1. 环境

- JDK 17+
- Maven 3.9+
- 首次 `mvn` 会联网拉 `unidbg-android:0.9.9`（之后可 `-o` 离线）

```bash
cd faee-unidbg
mvn -q clean compile
```

## 2. 跑官方 demo（JUnit）

仓库里已有 51 个 JUnit 测试类，就是可直接运行的示例。`mvn test -Dtest=类名`：

```bash
# 关卡 A：APK 变出的 vm.json 能否在 Unicorn 里初始化 Dart VM
mvn -q test -Dtest=U11GenericGateTest

# 函数级：按名字 + 参数调用真实闭包
mvn -q test -Dtest=U11GenericInvokeTest

# 调试器：断点 / 条件断点 / 单步 / 步过 / 寄存器 / 内存
mvn -q test -Dtest=DebuggerTest

# 真业务函数按名调用 + 真机 truth 逐字段比对
mvn -q test -Dtest=U11ArgInvokeTest
```

这些测试依赖本地资产（快照、`truth.json`、特定 App 的 SO），路径在测试类的 `System.getProperty` 默认值里，可用 `-Dfaee.vm.json=...` 等覆盖。

## 3. 两个带 main 的示例

### 3.1 FaeeDemo —— 按名字调函数

```bash
mvn -q compile exec:java \
  -Dexec.mainClass=com.faee.unidbg.FaeeDemo \
  -Dexec.args="<vm.json> <libflutter.so> <libapp.so> [库::]函数名 [参数...]"
```

示例：

```bash
# 不写库前缀默认 dart:core；按 params 版本自动选路径（v11+ 顶层 Dart_Invoke，≤v10 堆 Closure）
mvn -q compile exec:java \
  -Dexec.mainClass=com.faee.unidbg.FaeeDemo \
  -Dexec.args="profiles/myapp.vm.json libflutter.so libapp.so identityHashCode 3"

# 显式库前缀（顶层函数在其他库时用）
mvn -q compile exec:java \
  -Dexec.mainClass=com.faee.unidbg.FaeeDemo \
  -Dexec.args="profiles/myapp.vm.json libflutter.so libapp.so dart:math::max 3 7"
```

参数解析：纯整数按 `Dart_NewInteger` 传，其余按 `Dart_NewStringFromCString` 传。
输出 `INVOKE-PASS` 才是真成功；调用失败会原样打印错误并非零退出。
3.13+ 样本（如 Veto/Nexus）实测 `identityHashCode 3 -> 34803`、`7 -> 81207`。

### 3.2 DebugDemo —— 断点 / 单步 / 内存

```bash
mvn -q compile exec:java \
  -Dexec.mainClass=com.faee.unidbg.DebugDemo \
  -Dexec.args="<快照目录> <libapp.so> <函数描述.json> [函数名] [入参整数]"
```

仓库自带的可跑组合：

```bash
mvn -q compile exec:java \
  -Dexec.mainClass=com.faee.unidbg.DebugDemo \
  -Dexec.args="../unicorn_poc/e26_out ../analysis/billd/lib/arm64-v8a/libapp.so functions/ddg.json ddg 65"
```

函数描述 JSON 格式见 `functions/ddg.json`，关键字段：`entry_vaddr`、`inner_vaddr`、`calling_convention`。换成你自己的函数需要提供对应真机快照和入口地址。

## 4. 写自己的 Java 类

### 放哪个目录（Maven 标准结构，不用改 pom）

| 目的 | 目录 | `package` 声明 | 怎么跑 |
|---|---|---|---|
| 一次性试验 / 示例（unidbg 官方示例就是这种） | `faee-unidbg/src/test/java/com/faee/unidbg/test/` | `com.faee.unidbg.test` | `mvn -q test -Dtest=你的类名` |
| 长期复用的调用类 / 工具 | `faee-unidbg/src/main/java/com/faee/unidbg/` | `com.faee.unidbg` | 和 `FaeeDemo.java` 并列，`mvn compile exec:java -Dexec.mainClass=...` |

文件命名 = 类名 + `.java`，路径层级必须和 `package` 一致。`pom.xml` 不需要改，Maven 会自动编译这两个目录。

两个现成模板就在这两个位置，照着改最快：
- `src/test/java/com/faee/unidbg/test/U11ArgInvokeTest.java`（按名传参 + 真机 truth 比对）
- `src/main/java/com/faee/unidbg/FaeeDemo.java`（带 `main`，命令行传函数名和参数）

注意：不要写到 `releases/FAEE-v0.1.0-test/` 那个解压目录里——那是交付快照，改了不会进源码，下次解压就没了。要长期用就在 `C:\Users\yfh\Desktop\FAEE_P0\faee-unidbg\` 这个仓库里写。

### 核心四步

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

    DartVmRuntime.InvokeResult r = rt.invokeClosureWithArgs("identityHashCode", 3);
    System.out.println(r);
}
```

两种调用 API：

| API | 用途 | 前提 |
|---|---|---|
| `invokeClosureWithArgs(nameSubstr, args...)` | 按名字子串找堆内 Closure，带参调用 | 函数必须在快照里保留为 Closure，未被 tree-shake（≤3.12） |
| `invokeTopLevel(libraryUrl, functionName)` | 官方 `Dart_Invoke` 路径调顶层函数 | 顶层函数未被 tree-shake，需要库 URL |
| `invokeTopLevelWithArgs(libraryUrl, functionName, args...)` | 顶层函数带参调用（3.13+ 推荐） | 顶层函数未被 tree-shake；参数支持 Number/String |

**3.13+ 请用顶层带参路径**：Dart 3.13 的合并快照下堆里不再保留可扫描的业务 Closure
（`invokeClosureWithArgs` 会报"找不到 Closure"），但 `Dart_Invoke` 仍能按
`library::function` 调到真实顶层函数。例：
```java
DartVmRuntime.InvokeResult r = rt.invokeTopLevelWithArgs("dart:core", "identityHashCode", 3);
// r.toString = "34803"，r.error = null —— 实测 Nexus 3.13.3 / Veto 3.13.2
```

调试 API：`new FaeeDebugger(backend, breakpointManager, annotator)`，
支持 `run` / `resume` / `stepInto` / `stepOver` / `runUntil` / `runUntilReturn`，
断点命中后可读 `formatRegisters()` 与 `MemoryViewer.hexdump()`。

## 5. 能力边界（不要当成 unidbg 的任意函数调用）

1. **函数级受 App 快照限制**：被 tree-shake 掉的函数找不到 Closure，`invokeClosureWithArgs` 会如实失败。
2. **调试需要入口地址**：entry/inner vaddr 来自静态分析或真机快照，不是给个函数名就自动定位。
3. **返回值尚未完全对象化**：`raw=[null]` 表示原始对象槽没还原，能拿到的是 `toString` 与参数敏感性。
4. **3.12+/3.13+ 关卡 A 已适配**：
   - Dart 3.12 起 compressed heap reserve 从 8GiB 涨到 72GiB（guard 32G + heap 4G + guard 32G）。
     框架用"虚拟预留"策略：向 Dart 返回 4GiB 对齐的 reserve 基址，后端只实映射
     [base+32G, +4G) 的真实 heap 段（guard 区从不 touch）。实测 BiliTune 3.12.2 / olib 3.12.0 通过。
   - Dart 3.13 起两处结构变更（官方 dart_api.h 确认）：libapp.so 快照从 4 符号合并为
     `_kDartSnapshotData`/`_kDartSnapshotText`；`Dart_InitializeParams` v11 移除 vm_snapshot 字段、
     回调前移 16 字节。框架按 params 版本选布局，profile 层自动映射合并符号。
     实测 Nexus 3.13.3 / Veto Messenger 3.13.2 完整 one_click 通过。
   - 3.13 函数级已补全：合并快照下堆扫描拿到的是误判 candidate（压缩指针高位巧合命中
     cid=57），`invokeClosureWithArgs` 不可用；改用 `invokeTopLevelWithArgs` 走
     `Dart_Invoke(lib, fn, argc, argv)` 真实带参调用。实测 `dart:core::identityHashCode`
     3→34803 / 7→81207（参数敏感，与 ≤3.12 一致），Nexus 3.13.3 / Veto 3.13.2 均 PASS。
   注意这仍是补环境，结果不标 clean；无论哪条路径，被 tree-shake 掉的函数都找不到。

## 6. one_click.py 的定位（保留，但只是上游）

```bash
python scripts/one_click.py <apk> --profile-id ID --app-name NAME --app-version VER --gate-only
```

它做的是 Java 侧做不了的前置准备：

1. 从 APK 提取 SO → 构建 profile
2. 解析 engine commit / ABI → 生成 vm.json
3. 校验 SO → 跑一次关卡 A 冒烟

产物（vm.json + 两个 SO）就是第 3、4 节 Java demo 的输入。通关后真正的使用方式仍是 Java，不是这个命令行。
