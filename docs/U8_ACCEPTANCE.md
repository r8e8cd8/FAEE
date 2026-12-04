# U8 验收报告 — 静态分析联动（2026-12-04）

## 里程碑达成

**外部静态分析工具（Blutter / DAE / AOTopsy）的产物能导入 FAEE，转成统一函数描述，驱动地址定位与断点。这是"第一阶段：静态分析对接"的核心。**

测试：`StaticAnalysisImportTest` 4/4；全量 32/32 通过。

## 分工口径

按 `docs/POSITIONING.md`：

- 静态层（DAE / AOTopsy / Blutter）解决"代码在哪里、大致做什么"——相当于 IDA。
- FAEE 解决"代码如何运行、运行过程中发生什么"——相当于 Unidbg。

FAEE 不重新实现伪代码恢复，只消费静态产物里**可验证的地址事实**（入口 vaddr / 代码范围 / 名字）。

## 实现

`dart/function/ExternalStaticImporter`：

| 输入 | 解析依据 | 输出 |
|---|---|---|
| Blutter `asm/*.dart` | `// ** addr: 0x..., size: 0x...` 真实注释 + 方法签名行 | `FunctionDescriptor`（name/entry/semantic） |
| DAE / AOTopsy JSONL | 每行 `name` + `entry`/`address` | 同上 |
| 统一清单 `faee.functions/v1` | `functions[]` 数组 | 同上，可 round-trip 导出共享 |

`FunctionRepository.load()` 支持单函数 `faee.function/v1`、FAEE 发现结果 `FAEE.target_function/v1`、统一清单 `faee.functions/v1` 三种格式。

## fail-closed 约束

外部静态结果**一律标 `callingConvention=unverified`**：静态产物不能证明参数落点，只能定位/下断点，禁止直接调用。这就避免了 E17 的教训——静态猜测函数入口/语义被真机证伪。要变成可调用，必须经真机验证后换 `smi-stack-arg0` 等已验证约定（见 U4 `ddg.json`）。

## 逐项验收

| 测试 | 内容 | 结果 |
|---|---|---|
| `testImportBlutter` | 解析两个真实形态的 Blutter addr 注释，名字/入口/size 正确，约定 unverified | ✅ |
| `testImportJsonLines` | 解析 DAE/AOTopsy JSONL 的 `entry` 与 `address` 两种字段 | ✅ |
| `testUnifiedRoundTripAndAddressResolution` | 导出统一清单 → 文件加载 → `FunctionAddressResolver` 按名定位入口、绝对地址反查函数、模块偏移换算 | ✅ |
| `testUnverifiedCannotBeInvoked` | 静态导入函数不带真机 truth、约定为 unverified，无法进入执行路径 | ✅ |

## 边界

- 导入的是**地址事实**，不是伪代码语义；伪代码仍由 DAE/AOTopsy 负责阅读。
- Blutter 解析覆盖 `// ** addr:` 注释形态；若上游改版需同步更新正则。
- 地址一律为模块内 vaddr，运行时由 `FunctionAddressResolver` 加基址——不写死任何 App 绝对地址。
- 跨 App（LocalSend）端到端是 U9，本文只验证导入与定位链路。
