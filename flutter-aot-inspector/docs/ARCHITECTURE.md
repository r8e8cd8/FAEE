# 架构设计

## 1. 设计目标

把实验阶段散落在 `faee_host.c` 与各 shell 命令中的能力，重组为可复用工程模块，同时：

- **保真**：不改动已验证的实验代码与二进制行为；工程层只是调用方。
- **可回溯**：每条结果都带 `evidence`（实验编号 + commit + 日志路径）。
- **可配置**：二进制相关的偏移、cid、flag 从代码中抽离到 `profiles/`。
- **可扩展**：第二 App、第二 Dart 版本接入时，主要工作落在 profile 与 runtime 层，不触碰 execution 逻辑。

## 2. 模块边界

| 模块 | 职责 | 明确不做 |
|---|---|---|
| `common` | 结构化日志、统一结果模型 | 不知道业务语义 |
| `host` | adb 设备发现、命令下发、文件推送、端口转发 | 不知道 Dart/VM 概念 |
| `agent` | 把 stage 调用映射为 agent 二进制命令行，解析 stdout | 不实现 VM 逻辑、不碰对象内存 |
| `runtime` | Profile 加载/校验、环境识别、偏移与能力查询 | 不执行函数 |
| `discovery` | 解析 `e10sig`/`e9closure` 输出，产出候选函数清单 | 不判断调用资格 |
| `analysis` | 解析签名、对象布局，给出调用条件判断 | 不执行函数 |
| `execution` | 阶段化编排（Pipeline），调度上述模块 | 不实现具体 VM 操作 |
| `validation` | 字段级语义验证、四路基线回归 | 不修改任何 Dart 对象 |

**关键隔离**：agent 层是唯一与 `faee_host` 进程交互的地方。上层模块只见 Python 对象，不见命令行与 adb。

## 3. 数据模型

### 3.1 ExecutionResult（统一结果）

```
stage: str              # 产生结果的 stage / 模块
status: ok|failed|skipped
data: dict              # 结构化结果
evidence: list[str]     # 证据引用（E13 / 66fd151 / 日志路径）
errors: list[str]
duration_ms: int
```

设计意图：任何一步失败都能明确"谁失败、依据什么、在哪份日志"。

### 3.2 Runtime Profile

JSON，schema 见 `config/schema/runtime_profile.schema.json`。四个顶层块：

```
target       平台信息（android_api / abi / device）
runtime      Engine / Dart VM / AOT 模式 / 二进制指纹
offsets      二进制相关常量（每项带 applies_to 与 evidence，禁止当作通用值）
capabilities 该环境已验证的 VM API 能力
evidence     来源 App / 实验 / 状态
```

**offsets 的硬约束**：每项必须带 `applies_to` 字段（如 `"libflutter.so@3.11.5@LocalSend-build"`）。ProfileLoader 在读取时强制校验；跨二进制复用而未更新 `applies_to` 会被拒绝。这是把 `FLAG_interpret_irregexp` 的 `0xaf5170` 从"硬编码"变成"环境能力描述"的关键。

### 3.3 Capability Registry

JSON，schema 见 `config/schema/capability_registry.schema.json`。每条：

```
status      verified | limited | unsupported | untested
evidence    [{ experiment, commit, log }]
reason      为什么是这个状态（不只是结论）
constraint  适用边界
```

当前登记的能力及状态以 E13 实测为准，例如：

- `closure_invoke` / `positional_arguments` / `field_decode_readonly` → `verified`
- `regexp_interpret_config`（`FLAG_interpret_irregexp=1`）→ `limited`（仅当前二进制、显式开启）
- `named_arguments` → `unsupported`（`Dart_InvokeClosure` 无 arg_names）
- `getter_receiver` → `untested`
- `cross_app` → `untested`

## 4. Execution Pipeline

十阶段定义（对应 `execution/pipeline.py`）：

```
1  ingest          接入 App（加载 profile）
2  identify        识别运行环境（读取 runtime 信息）
3  scan            扫描真实对象（e10sig / e9closure）
4  discover        发现候选函数（按名字/签名筛选）
5  parse_signature 解析函数签名（VALUE / named / 参数类型）
6  check_callable  判断调用条件（参数可达性 / flag 依赖 / 边界）
7  invoke          执行真实函数（e9invoke / e13multi）
8  decode_result   只读解析返回值（e6_read_string 路径）
9  validate        业务语义验证（validation.semantic）
10 report          生成带证据的报告
```

**当前实现程度**：P0 阶段提供阶段常量、阶段接口、以及"已验证路径"的可调用封装；不假装自动化全部完成。E14 将把阶段 3–9 串成一次命令完成的工作流。

## 5. 环境建设三层（用户定义）

| 层次 | 内容 | 阶段 |
|---|---|---|
| 环境记录 | Android 版本 / ABI / Engine / Dart VM / AOT 信息 | **现在**（P0 profile） |
| 环境抽象 | 版本识别、偏移适配、API 能力检测、配置管理 | E14 |
| 环境兼容 | 多设备、多 Engine、多 Dart 版本、不同 App 实测 | E15 之后 |

## 6. 与实验基线的接口契约

`agent/bridge.py` 调用契约（只读封装，不改 agent）：

```
faee_host <lib_dir> <stage> [args...]
```

已登记 stage 与参数（`faee_host.c` 实测）：

| stage | 参数 | 用途 |
|---|---|---|
| `e6` | — | main() 执行链基线 |
| `e81` | — | 堆 Library Handle + URL 验证 |
| `e9base` | `<lib> <fn> i:<n>\|s:<str>` | 官方 Dart_Invoke 基准（需 pragma） |
| `e9closure` | `[nameSubstr]` | 堆中 Closure 扫描 |
| `e9invoke` | `<nameSubstr> [i:<n>\|s:<str> ...]` | 真实 Closure 间接调用 |
| `e10sig` | `[nameSubstr] [libSubstr]` | 精确签名解析 |
| `e13multi` | `<rounds> 's:<str>' ...` | 同进程多轮交叉执行 + 四字段解码 |

`e9invoke` / `e13multi` 依赖 `FAEE_IRREGEXP=1` 才能执行含 RegExp 构造的函数（如 `_parseEntry`）；该 flag 由 profile 的 `offsets.flag_interpret_irregexp` + `capabilities.regexp_interpret_config` 描述，默认关闭。

## 7. 非目标（当前阶段明确不做）

- 不实现命名参数传递（P1）；`Dart_InvokeClosure` API 无 arg_names。
- 不实现 getter receiver 构造（P2）。
- 不支持第二个 App 的完整调用（E15 只要求对象发现 + 签名分析）。
- 不把当前二进制的 BSS 偏移当作 Dart VM 通用常量。
- 不改 `faee_host.c`，不补 AOT 字典，不伪造任何 VM 元数据。
