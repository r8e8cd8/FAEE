# FAEE-Unidbg 完整开发路线（指导文件）

> 本文件是 FAEE-Unidbg 模块的唯一开发指导，所有后续任务（U1 → U10）必须遵循本文档执行。
> 当前仓库根目录：`C:\Users\yfh\Desktop\FAEE_P0`（branch: main）

## 进度总览（2026-12-04 更新）

基于 git 记录与 `实验记录.md`（E1–E26、M1 里程碑达成，commit `9375843` / `2074ab9` / `bec7623`），现有 FAEE 侧（Unicorn/真机链路）已完成的能力：

| 项 | 状态 | 依据 |
| --- | --- | --- |
| 静态分析 / AOT 工件提取（libapp.so、libflutter.so、ELF 解析） | ✅ 完成 | E1–E13 |
| 第二 App（BilldDesk Dart 3.10.8）对象发现与通用加载 | ✅ 完成 | E15 |
| 真机执行 Dart 业务函数 + 断点/Trace/条件断点/改寄存器 | ✅ 完成 | E23、P0–P7、M1（E24 18/18） |
| 真机 PP/dispatch/THR 快照采集与反序列化 | ✅ 完成 | E25 |
| PP 指向真实堆对象引用图回放 | ✅ 完成 | E26 |
| Unicorn Sandbox（真机 dump → 模拟 decode/执行闭环） | ✅ 完成 | E21/E22、sandbox 子命令 |
| Python CLI | ✅ 已有（`sandbox` 等子命令） | v1.1.0 |

Unidbg 侧（本路线图 U1–U10）**全部未开始**：

| 里程碑 | 状态 |
| --- | --- |
| U1 Unidbg 独立执行 ARM64 | ✅（2026-12-04，docs/U1_ACCEPTANCE.md） |
| U2 加载 Flutter SO | ✅（2026-12-04，docs/U2_ACCEPTANCE.md） |
| U3 恢复真实 Dart 对象 | ✅（2026-12-04，docs/U3_ACCEPTANCE.md） |
| U4 独立执行真实 Dart 函数 | ✅（2026-12-04，docs/U4_ACCEPTANCE.md，ddg 18/18） |
| U5 参数和返回值正确 | ✅（2026-12-04，docs/U5_ACCEPTANCE.md；进入/返回现场、寄存器快照 12/12） |
| U6 断点和单步调试 | ✅（2026-12-04，docs/U6_ACCEPTANCE.md；条件断点、单指令、步过、跑到地址/返回） |
| U7 调用链与内存追踪 | ✅（2026-12-04，docs/U6_ACCEPTANCE.md；BL/BLR/RET 调用树 + 内存 hexdump/diff/读写跟踪） |
| U8 静态分析联动 | ✅（2026-12-04，docs/U8_ACCEPTANCE.md；Blutter/DAE/AOTopsy 产物导入 + 地址定位 + 断点） |
| U9 第二个 Flutter App 通过 | ✅ 完成：LocalSend 3.11.5 的 4 个 AOT 叶子闭包端到端 truth 矩阵 4/4（cid=86/86/10327/88，返回对象 0x20 字节逐字段一致，可重复）；含 JIT 长函数仍按 §8 边界迭代调试 |
| U10 发布完整 FAEE | 🔶 进行中：v1.2.0 发布文档已整理，未推送/未建远端 tag |
| U11 VM 内重建 Dart VM | 🔶 关卡 A 已通过（补环境，非 clean）：`Dart_Initialize` 真实返回 NULL，`blocker=NONE`、svc=52、Maven 42/42。三个具体缺陷已修：X0 写无效寄存器 0、Unidbg 0.9.9 的 `prctl` 缺 `PR_GET_NAME(16)` option、保留区内 MAP_FIXED mmap 需等价 `mem_protect`。函数级调用已完成：独立 VM 内 AOT 零参数叶子 truth 4/4（cid/ToString/0x20 字节全一致）；自定义参数传递已验证 2/2（`max(3,7)→7`、`max(10,2)→10` 整数生效；String 抵达被 Dart 精确报 `Tried calling`/`Found`），Maven 47/47。`object.cc:9223 unreachable code` 墙已破（复用 E12 结论：置 `FLAG_interpret_irregexp=1` 走解释执行）；堆分配型业务函数 `_parseEntry(String)` 9 组自定义实参 → `ChangelogEntry` 四字段与真机 oracle 逐字段一致 **9/9**（Maven 49/49）。跨版本迁移第一阶段已完成：`Dart_InitializeParams.version` 改为 profile 字段（3.6.2=8 / 3.11.5=9），eBay 3.6.2 关卡 A + `_newEmpty`/`max` 语义级执行链真实通过（`U11CrossVersionRuntimeTest`；无 eBay 真机 oracle，cid 20683≠88，不宣称逐字节 truth；Maven 51/51）。eBay 真机 oracle 也已采集（3.6.2 版探针由 `gen_ebay_probe.py` 从 `.vm.json` 自动生成）：`_newEmpty` cid/ToString/0x20 字节与独立 VM 逐字节一致、`max` 两组一致，Maven 51/51。第四步闲鱼 2.19.6 验证**未通过并如实入账**：官方 symbols.zip 与 APK 内 SO 属不同构建、`Dart_Initialize@0x818a90` 错位，关卡 A 返回 -1 且 svc=0；`U11IdlefishRuntimeTest` 是已知阻塞诊断而非通过证明（详见 `docs/IDLEFISH_SYMBOL_MISALIGNMENT.md`）。N1 补丁消融（2026-12-06）：`initialized_` 硬性前置、`precompiled_mode` 只影响 ToString、DLRT 函数地址补丁冗余，收窄无符号接入范围。Q1 同日晚收口：`null_` 哨兵**不需要恢复** —— heapBase 改由模拟器自己拦截的 8GiB reserve 基址提供（零符号/零对象分配），两版本等价性实测一致，`sentinels` 降为 profile 可选字段，生成器 `null_` 改 optional；新增 `U11NoNullSentinelProfileTest` 用删掉整个 `sentinels` 的 profile 跑通完整链并与真机 oracle 逐字段一致；N6 剥离 SO 复核修正 ldr/cmp 配对判据后两版本 6/6。Q3' 已于 2026-12-06 晚闭环：trace 录到 358 条真实 AOT 指令（入口 `0x13b83c5c`、ret `0x13b83d94`），direct replay 全程 0 次 `Dart_*` API、CodeHook 精确停在 AOT 自身 `ret`、0 次未映射访问、X0=`0x10000000e`=`heapBase 0x100000000 + Smi(7)<<1`，2/2 PASS；关键细节是 `emu_start` 的 `until` 会越 TB 进入 Dart API 尾段，必须用 CodeHook 在 AOT ret 前 `emu_stop()`。Q3' 后续已产品化为 `AotDirectEntryExecutor.record/replay`，跨参数/返回类型/跨 Dart 版本（billd v9）均过，并验证脱离 Dart API 的 AOT 现场可断点/单步；**2026-12-06 晚进一步突破复杂业务函数**：`Q3BusinessFunctionTest` 把 localsend `_parseEntry(String)` 脱离 Dart API 直接回放，9 组真机 truth 输入全过，返回 ChangelogEntry 经新增 `decodeChangelogEntryAt()` 解码后逐字段对齐真机（推翻"Q3 仅限叶子"边界）。下一步是 JIT 边界与第二个版本的复杂对象解码（跨 App 泛化）。详见 [`POSITIONING.md`](POSITIONING.md) §13–§20、**一手证据见 [`U11_GATE_A_MMAP_ROOTCAUSE.md`](U11_GATE_A_MMAP_ROOTCAUSE.md)** §9–§10、`实验记录.md` §Q1 |

> 注意：U3/U4 的「验收对象」是 Unidbg 侧结果，现有 FAEE（Unicorn/真机）已完成的功能不直接抵扣 U 里程碑，只能作为输入复用（Dump 格式、对象解析、函数发现结果）。

## 〇、四条硬性原则

1. **保留现有 FAEE，不推倒重写。**
2. **Unidbg 作为底层依赖，不自己重新实现 ARM64 CPU。**
3. **不修改原有 `faee_host.c`，不破坏已有功能。**
4. **每一步必须有测试结果，通过后才能进入下一步。**

补充红线：

- 不得删除已有功能；不得破坏现有 Python CLI；不得覆盖现有 Unicorn Sandbox。
- 不得将 LocalSend / BilldDesk 特定地址写死在通用代码中。
- 遇到问题时先定位根因，**不能通过伪造执行结果、空 Stub 或跳过测试来宣称成功**。
- 每个阶段验收后才能进入下一阶段；U1 完成后停止，不得擅自进入 U2。

---

## 第一阶段：建立 Unidbg 工程

目标 U1：独立运行 ARM64 代码

### 步骤 1：检查现有仓库

1. 拉取最新 FAEE 代码，检查 Git 工作区是否干净。
2. 记录当前 Git commit。
3. 输出完整目录树，检查 `sandbox/`（当前对应 `unicorn_poc/`）、Dump 文件格式、`runtime/stages/`、现有 Python CLI。
4. 输出已有功能清单，标记不能修改的文件。
5. 建立改造前基准测试。

**验收：形成 `docs/UNIDBG_BASELINE.md`。**

### 步骤 2：研究 Unidbg

1. Fork 官方 Unidbg 仓库，或作为 Maven 依赖引入；确定具体版本，阅读许可证。
2. 确认以下 API：ARM64 Emulator 创建、ELF 加载、内存映射、寄存器读写、指令执行、代码 Hook、内存读写 Hook、异常处理。
3. 整理 API 对照表。

**验收：形成 `docs/UNIDBG_API_MAP.md`。**

### 步骤 3：建立 Java 子项目

```
faee-unidbg/
├── pom.xml
├── src/main/java/com/faee/unidbg/
│   ├── FaeeMain.java
│   ├── emulator/FaeeEmulator.java
│   ├── emulator/AndroidEnvironment.java
│   ├── loader/FaeeLibraryLoader.java
│   └── test/Arm64ExecutionTest.java
└── src/test/java/
```

1. 创建 Maven 工程，配置 Java 版本，添加 Unidbg 依赖与日志依赖。
2. 创建 ARM64 Emulator，配置 Android API 环境。
3. 实现启动/关闭、错误日志、命令行入口。
4. 编写单元测试。

**验收：Java 工程可以独立启动和关闭 ARM64 Emulator。**

### 步骤 4：验证 ARM64 执行

1. 创建一段独立 ARM64 测试机器码（汇编后写入，不得手算伪造）。
2. 分配模拟内存，写入机器码，设置初始寄存器与栈空间。
3. 执行机器码，读取返回寄存器，校验结果。
4. 测试非法地址异常、断点和指令跟踪，保存执行日志。

**验收：真实执行 ARM64 指令并得到预期结果，而不是仅仅完成 Emulator 初始化。**

---

## 第二阶段：加载 Flutter SO

目标 U2：加载真实 Flutter AOT 文件

### 步骤 5：实现 ELF 加载器

1. 提取 LocalSend arm64 APK，获取 `libflutter.so` 与 `libapp.so`。
2. 解析 ELF Header / ELF64 / AArch64 / Program Header / Section Header / LOAD 段 / 动态符号表 / 重定位表 / 依赖库。
3. **优先使用 Unidbg 原生 ELF 加载能力，不要自己再造一套 ELF Loader。**
4. 加载两个 SO，记录基址、映射区间，验证代码段可读。

### 步骤 6：处理 Flutter 运行环境

1. 分析 `libapp.so` 外部符号与 `libflutter.so` 依赖（JNI / libc / Dart VM 符号）。
2. 分类外部调用：必须实现 / 可复用 / 暂不需要。
3. 实现必要 Stub，标记调用次数和参数，记录未解决符号，形成依赖清单。

**验收：两个 SO 成功加载，依赖问题透明可追踪。加载成功 ≠ Dart VM 已初始化。**

---

## 第三阶段：接入现有 FAEE Dump

目标 U3：恢复真实 Dart 对象（最重要的阶段之一，复用现有 FAEE Dump 能力，不重新开发真机采集器）

### 步骤 7：统一 Dump 格式

1. 检查现有 Sandbox Dump 的字段、代码段/数据段/对象堆保存方式、地址类型、是否记录基址 / Dart 对象引用 / 类型 / 长度 / 权限 / 线程状态。
2. 定义统一 JSON 元数据格式与二进制内存数据格式，为每个内存区域增加校验值。
3. 编写 Dump 格式验证器。

```
faee-unidbg/src/main/java/com/faee/unidbg/snapshot/
├── SnapshotManifest.java
├── SnapshotReader.java
├── MemoryRegion.java
└── SnapshotValidator.java
```

**验收：能够读取现有 Dump，并输出完整内存区域清单。**

### 步骤 8：实现内存映射器

1. 识别代码区域 / 只读数据 / 可读写数据 / Dart Heap，计算原始地址范围，设计模拟地址布局，写入内存并恢复权限。
2. 建立原始⇄模拟地址双向映射，修复重定位指针，检查跨区域 / 无效指针，输出映射日志。

**两条铁律：**

- **不能无差别地修改所有内存中的数值**——必须区分真正的指针、Smi、Tagged Pointer、整数和普通数据。
- **不能把原始 SO 的代码段与 Unidbg 已加载的 SO 重复映射**——必须明确采用哪套地址布局，避免代码、重定位和快照之间冲突。

### 步骤 9：实现 Dart 对象解码器

1. 读取现有 FAEE 对象解析代码，整理 Dart 对象头布局。
2. 实现 Tagged Pointer / Smi 解码、Heap Object 地址识别、String / Array / Instance / Closure / Function 对象识别与内容读取。
3. 处理不同 Dart 版本对象布局差异，增加非法对象检测，输出 JSON 对象信息。

```
dart/
├── object/  (DartObject, DartObjectHeader, DartString, DartArray, DartInstance, DartClosure)
└── decode/  (TaggedValueDecoder, DartObjectDecoder)
```

**验收：从 Unidbg 内存中读取真实 String / Array / Instance，与真机 Dump 解析结果一致。**

---

## 第四阶段：实现 Dart AOT 函数执行

目标 U4：独立执行真实 Dart 函数（FAEE 真正区别于普通 Flutter 分析器的地方）

### 步骤 10：建立函数描述系统

接入现有 FAEE Function 发现结果（入口地址、模块、代码范围、签名、参数数量、返回类型、静态/实例方法、Closure 关联），设计统一 `FunctionDescriptor`，支持 JSON 导入导出。

```
dart/function/  (FunctionDescriptor, FunctionRepository, FunctionAddressResolver, FunctionMetadataReader)
```

### 步骤 11：实现 Dart 调用约定适配

1. 研究目标 Dart AOT 版本的 ARM64 调用约定：receiver 传递、Closure 调用、隐式参数、栈参数、寄存器参数、返回值、栈帧布局。
2. 实现参数准备器、返回值读取器、调用现场保存/恢复，并增加调用约定测试。

```
dart/call/  (DartCallingConvention, DartArgumentMarshaller, DartReturnValueReader, DartCallContext)
```

**不能根据普通 C 调用约定直接推断所有 Dart AOT 调用方式**——优化后的函数、未装箱数值参数、Closure 和运行时入口需分别验证。

### 步骤 12：实现函数调用器

接收 FunctionDescriptor → 校验代码地址/内存映射/依赖对象 → 创建调用上下文 → 准备参数与栈 → 设置返回地址/寄存器/PC → 执行 → 捕获异常与返回寄存器 → 解码返回对象 → 保存执行日志 → 返回统一执行结果。

```
dart/execution/  (DartFunctionInvoker, DartExecutionContext, DartExecutionResult, DartExecutionException)
```

### 步骤 13：处理运行时依赖（不能跳过）

1. 捕获目标函数的所有外部调用：Dart VM Runtime Entry / Flutter Engine / libc / JNI / 内存分配 / 异常处理 / GC / TLS 与线程状态。
2. 分类处理：纯计算辅助函数真实执行；暂不需要的功能用受控 Stub；无法模拟的调用明确报错；记录每次外部调用。

**不要把所有未实现的 Runtime Entry 都用空 Stub 替代——即使函数没崩溃，结果也可能是完全错误的。**

### 步骤 14：真机与模拟执行对照

1. 选定真机已成功执行的目标函数，固定输入参数与初始对象。
2. 真机执行并记录参数/返回值/关键对象变化。
3. Unidbg 恢复对应快照，相同输入执行，逐项比较对象内容、数值结果与异常情况。
4. 分析差异 → 修复 → 重复验证。

**验收：至少一个真实 Dart 业务函数在不依赖原 App 进程的情况下独立执行，且与真机结果一致。**

---

## 第五阶段：实现动态调试器

目标 U5 / U6 / U7：拥有 IDA + Unidbg 式调试能力
（U5 参数与返回值、U6 断点和单步、U7 调用链与内存追踪；与进度总表/验收总表口径一致）

| 步骤 | 内容 |
| --- | --- |
| 15 | 断点系统：绝对地址/模块偏移/函数入口断点、增删、启停、命中统计与日志、条件断点、多断点、配置保存 |
| 16 | 执行控制：开始/暂停/继续、单指令、单步跳过、指定地址执行、最大指令数与超时保护、异常暂停、状态保存 |
| 17 | 寄存器查看：X0-X30、SP、FP、LR、PC、NZCV；十六进制/十进制显示、地址解析、断点现场保存 |
| 18 | 参数与返回值：入口暂停读参数寄存器 → 按调用约定识别 → 解析 Tagged/Smi/String/Instance → 展示字段；返回位置读返回寄存器并解码；保存调用前后对照 |
| 19 | 内存查看：hex/ASCII 展示、Dart 对象解析、引用与字段展示、读写跟踪、执行前后内存比较 |
| 20 | 调用链追踪：函数入口与 BL 识别、记录目标/寄存器/参数/返回地址/返回值、层级关联、调用树、按地址或函数筛选、JSON 导出 |

**验收：能在真实 Dart 函数内部设断点，停下来查看参数、寄存器、对象内容，并继续执行到返回。**

---

## 第六阶段：静态分析和动态调试整合

目标 U8：静态分析联动，形成完整工具
（与外部 DAE / AOTopsy / Blutter 产物对接；与进度总表/验收总表口径一致）

### 步骤 21：接入反汇编能力

接入 ARM64 反汇编引擎（推荐 Capstone，不必自行实现），反汇编函数指令，显示地址/机器码/汇编，识别 BL / BLR / RET，分析直接调用关系，建立函数交叉引用，关联现有 FAEE 函数发现结果。

### 步骤 22：地址定位和断点联动

输入函数名 → 查元数据 → 定位入口 → 显示反汇编 → 选指令设断点 → 启动模拟执行 → 断点暂停 → 展示寄存器/参数/内存 → 单步 → 展示下一条指令 → 恢复执行 → 保存调试记录。

### 步骤 23：统一命令行

```
faee inspect | dump | load | functions | disasm | invoke
faee breakpoint | step | registers | memory | trace
```

- Python CLI 负责统一入口；Java Unidbg 模块负责模拟执行。
- 两者通过明确的 JSON 请求/响应协议通信。
- **不允许两个模块各自维护一套互不兼容的函数元数据。**

---

## 第七阶段：通用化与项目发布

### 步骤 24：第二个 Flutter App 验证

LocalSend 完成全部基础测试后，用 BilldDesk 重新执行；识别 Dart 版本、对象布局、Runtime Entry、Flutter Engine 版本差异，建立版本 Profile，隔离版本相关逻辑，禁止写死任何 App 地址。

### 步骤 25：异常和稳定性测试

无效函数地址、无效对象指针、缺失内存区域、外部调用未实现、无限循环、递归调用、内存越界、非法指令、多次调用、快照恢复、版本不匹配、错误报告。

### 步骤 26：正式发布

整理架构 / 安装说明 / 环境要求 / Unidbg 修改记录 / 许可证 / 测试 APK 信息与结果；编写技术原理文档、调试器使用文档；准备演示案例与已知限制；发布 GitHub Release。

---

## 八、开发验收总表

| 里程碑 | 最终成果 |
| --- | --- |
| U1 | Unidbg 独立执行 ARM64 |
| U2 | 加载 Flutter SO |
| U3 | 恢复真实 Dart 对象 |
| U4 | 独立执行真实 Dart 函数 |
| U5 | 参数和返回值正确 |
| U6 | 断点和单步调试 |
| U7 | 调用链与内存追踪 |
| U8 | 静态分析联动 |
| U9 | 第二个 Flutter App 通过 |
| U10 | 发布完整 FAEE |
| U11 | 在 Unidbg 内重建 Dart VM（关卡 A 实测：卡在 32 位 mmap 上限，见 [`U11_VM_MODE.md`](U11_VM_MODE.md)、根因档案 [`U11_GATE_A_MMAP_ROOTCAUSE.md`](U11_GATE_A_MMAP_ROOTCAUSE.md)） |

---

## 九、当前位置与历史 U1 任务

**当前位置（2026-12-04）**：U1–U8 已全部验收（见各 `U*_ACCEPTANCE.md`）。E30 达成新里程碑——**真机 E25/E26 完整快照现场（THR 0x800 + BFS 闭包 9224 对象 + 同地址 bias）原样搬进 Unicorn，驱动 ddg wrapper 与真机 truth 18/18 逐值一致**，证明真机 dump 快照不仅字节一致、而且语义可用。核心攻坚点仍是任务 #87——**复杂对象函数端到端**（`main` body `0x7bf780`）：设备在线重取快照后已从 15→38 指令越过 `0x610` 卡点（THR 0x800 生效），新卡点是 `0x6f006803a8` 的运行时分配对象，需补 Dart 堆分配器/分配回放。E28 对象字段闭包缺口已实证修复（408/408 全解析、9224/9224 可达）。之后是 U9 第二个 Flutter App（LocalSend 端到端）、U10 发布。项目定位与工具分工见 [`POSITIONING.md`](POSITIONING.md)。

以下为路线图起草时的 U1 详细任务，保留作为历史基线（U1 已达成）。

**严格按 U1 → U2 → U3 推进，U3 → U4 是整个项目最大的技术关口。只要把现有 Dump 真正接入 Unidbg 并独立执行一个真实 Dart AOT 函数，就跨过了最重要的门槛。**

### U1 具体任务

- **Task 1 现状审计**：Git commit、工作区状态、目录树、现有 Unicorn Sandbox、Dump 格式、Java/Maven 环境，形成 `docs/UNIDBG_BASELINE.md`。
- **Task 2 Unidbg 技术调研**：版本选择、许可证、Emulator / 内存 / 寄存器 / 执行 / Hook / Trace API，形成 `docs/UNIDBG_API_MAP.md`。
- **Task 3 创建 Java 子项目**：`faee-unidbg` Maven 工程，实现 FaeeMain / FaeeEmulator / AndroidEnvironment / Arm64ExecutionTest。
- **Task 4 验证 ARM64 执行**：模拟内存 + 真实机器码 + 寄存器 + 栈 → 执行 → 读结果 → 校验 → 保存日志。
- **Task 5 验证调试接口**：读 PC/SP/通用寄存器、指令跟踪、基础断点验证，记录 API 用法。

### U1 验收条件（必须全部满足）

1. 原 FAEE 项目正常运行。
2. 原 Unicorn Sandbox 正常运行。
3. 新 Java 子项目独立编译。
4. Unidbg ARM64 Emulator 成功初始化。
5. 真实 ARM64 机器码成功执行。
6. 执行结果符合预期。
7. 可以读取执行后的寄存器。
8. 可以输出执行轨迹。
9. 测试可以重复运行。
10. 所有修改均有 Git 记录。

### U1 交付内容

完整源代码、Maven 配置、自动化测试、执行日志、`UNIDBG_BASELINE.md`、`UNIDBG_API_MAP.md`、U1 验收报告。

**U1 完成后停止，不得擅自进入 U2。**
