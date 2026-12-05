<!-- Repository-root display copy. Keep in sync with flutter-aot-inspector/README.zh-CN.md; only relative paths differ. -->
![FAEE — Flutter AOT 独立执行与动态调试框架](flutter-aot-inspector/docs/assets/logo.svg)

> **语言 / Language**: 简体中文 | [English](https://github.com/r8e8cd8/FAEE/blob/main/README.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-41%2F41-brightgreen)
![Platform](https://img.shields.io/badge/platform-arm64--v8a-lightgrey)
![Version](https://img.shields.io/badge/version-v1.2.0-blue)

# FAEE — Flutter AOT 独立执行与动态调试框架

FAEE 填补 Flutter / Dart AOT 逆向中「只能静态分析」到「能够独立模拟执行与动态调试」之间的缺口。借鉴 Unidbg 的设计思路、以 Unicorn 为底层：别人负责用 IDA / Blutter 找到 Dart 函数，FAEE 负责让这些函数脱离原 App 独立运行，并像调试 Native SO 一样下断点、看参数/返回值和 Dart 对象。

`flutter-aot-inspector` 是 FAEE 的 Python CLI 工具链（对象画像 / 部署 / 真机验证），完整框架还包括 `faee-unidbg`（Unidbg 执行与调试）、`host/`（真机 host）、`unicorn_poc/`（快照回放）。**权威定位与能力边界见 [`docs/POSITIONING.md`](docs/POSITIONING.md)。**

## 能做什么

- **独立执行真实 Dart 函数** — 自定义参数、获取真实返回值；真机 oracle 取真值 + Unicorn 快照回放（E30 ddg 18/18、U9 AOT 叶子 4/4）。
- **动态调试** — 断点、条件断点、单步、步过、调用链、寄存器与内存观察（U6/U7，12/12）。
- **执行真实 Closure** — 让目标 App 自己的 Dart 函数在 AOT 环境里跑起来，不是模拟、不是重写（E9.3 / E11）。
- **发现 AOT 堆里的对象** — 扫描 Library / Closure / Function，解析参数签名与入口点（E9 / E10；第二 App BilldDesk 实测 172 对象 + 172 签名全解析）。
- **验证业务语义** — 调用 App 自有解析器拿到返回对象，逐字段与源码预期比对（E12 / E13）。
- **从任意 APK 一键部署** — `profile-build` 自动画像 → `deploy` 编译推送 → 真机 e3 冒烟，换机器也能跑（E17）。

![FAEE 工作流：从 APK 到已验证的业务语义](flutter-aot-inspector/docs/assets/workflow.svg)

## 30 秒上手

```bash
cd flutter-aot-inspector
python faee_cli.py test        # 离线自检 41/41，先确认环境
python faee_cli.py deploy --apk <app.apk> --profile-id <id> \
  --app-name <name> --app-version <ver>
```

一条真实的分析命令（7 阶段全 ok，`passed: true`）：

```text
$ python faee_cli.py run _parseEntry "s:feat: add dark mode" --irrexpreg --validate
[INFO] profile 已加载 id=localsend-arm64 offsets=11
[INFO] 环境与 profile 一致 id=localsend-arm64
[INFO] 候选扫描完成 count=1 name_filter=_parseEntry
[INFO] 签名分析完成 fn=_parseEntry value=1 named=0 reachable=ok
passed: True
environment ok · discover ok · signature ok · capability ok · execute ok · decode ok · validate ok
```

> **第一次使用？** 先读 [`docs/QUICKSTART.md`](flutter-aot-inspector/docs/QUICKSTART.md)——从环境准备、NDK 探测到
> 分析自己 App 的完整步骤，零 Python 三方依赖，照做即可跑通。

**当前版本 v1.2.0** · 支持矩阵与已知限制见下方 [Limitations](#limitations) 与 [`CHANGELOG.md`](flutter-aot-inspector/CHANGELOG.md)。

---

## 定位与原则

Flutter/Dart AOT 独立执行与运行时分析框架（正式工程化实现）。

本项目把 `FAEE_P0` 仓库中 E1–E13 系列实验验证过的能力，封装为可复用、可配置、可回归的工程模块。**实验代码是证据基线，本项目是工程化实现，两者分离，互不覆盖。**

### 三层能力（已分层坐实，不可合并表述）

| 层级 | 结论 | 首次达成 |
|---|---|---|
| ① 让 Dart VM 执行真实 Closure | 通过 | E9.3 / E11 |
| ② 让 LocalSend 自有解析器在 AOT 中运行并产出对象 | 通过 | E12 |
| ③ 理解返回值并独立验证其业务语义 | 通过 | E13 |

**尚未验证**：P1 命名参数、P2 getter receiver。跨 App 通用性已在 E15 验证（对象发现 + 签名分析），但第二 App 的完整调用能力未验证。不得提前宣布完成。

### 五条不可越界原则

1. **不伪造**：不构造假的 Closure / Function / receiver / signature / kind_tag / 入口点。
2. **不篡改**：不修改 AOT 快照中的对象、签名、元数据，不补被裁剪的字典条目。
3. **不改基线**：`host/faee_host/faee_host.c` 是证据基线，一行不改；现有 stage 行为不变。
4. **配置化环境**：BSS 偏移、cid、flag 等二进制相关常量写入 `profiles/`，不散落在代码里。
5. **先封装后迁移**：先薄封装 + 回归通过，再逐步把能力迁入模块；不追求一次性重写。

---

## 快速开始

```bash
cd flutter-aot-inspector

# 统一测试入口：离线自检 23 项（不依赖设备）
python faee_cli.py test
# 含端到端 9 组（需设备在线）→ 共 32 项
python faee_cli.py test --e2e

# 查看能力注册表 / 环境档案
python faee_cli.py capabilities
python faee_cli.py profiles localsend-arm64

# 实测环境与 profile 对照（含二进制指纹校验）
python faee_cli.py verify

# 设备在线时：四路基线回归 / 执行流水线
python faee_cli.py regress
python faee_cli.py run _parseEntry "s:feat: add dark mode" --irregexp --validate

# 一键部署：APK → 自动画像 → host 变体 → 编译 → 推送 → e3 冒烟
python faee_cli.py deploy \
  --apk <app.apk> --profile-id <id> --app-name <name> --app-version <ver>
# 已有 profile 时跳过自动画像：加 --profile profiles/<id>.json
```

CLI 输出的每条结果都携带 `evidence`（实验编号 + commit），便于回溯到 `实验记录.md` 与 `host/*_raw.log`。
失败时输出结构化诊断（`reason` + `hint`），不臆造证据。

**Git Bash 路径提示**：`deploy` 默认从 profile 的 `host_lib_dir` 读设备目录，无需环境变量。
若手动传 `--remote-dir /data/...`，需在命令前加 `MSYS_NO_PATHCONV=1`，否则 MSYS 会误转路径。

---

## 验收结果

### P0 骨架实跑（2026-12-02）

| 验证项 | 结果 |
|---|---|
| 离线自检 `tests/test_smoke.py` | **23/23 通过**（统一入口 `faee_cli.py test`） |
| 环境识别 `verify` | Android 36 / arm64-v8a / Seeker 与档案一致；`libflutter.so`、`libapp.so` SHA-256 均匹配 |
| 四路基线回归 `regress` | E6-PASS / E8.1-PASS / E9.1 `81207` / E11 `EN_US` 全过 |
| 端到端九组 `e2e_validate.py` | **9/9 通过**（feat/fix/security/未知前缀/breaking/scopes/perf/i18n/docs），逐字段与源码预期一致 |
| 基线完整性 | `host/faee_host/faee_host.c` 未改动；既有 stage 行为不变 |

工程层在封装中修正了三处**解析层**问题（不改 agent）：

1. `e10sig` 数据行有 9 个数字列，正则少匹配一列导致发现阶段崩溃。
2. `category` 的 index 是 **int32 原始值**（0/1/2/3/4）；agent 的 `SmI=` 行只在偶数时打印且输出 `value>>1`（会把 other=4 误读成 2）。改从 `slots` 行的 `+0x08` 原始 hex 读取。
3. `scopes` 的底层 Array 有 null 容量余量，必须按 `GrowableObjectArray.length` 截断。

这三处都补进了离线自检用例，防止后续回归。详细报告见 `e2e_validation_report.json`。

---

## 核心系统

### 1. Runtime Profile（环境档案）

每个 App / 二进制组合一份档案，把"特定二进制的硬编码"变成"环境能力描述"。

- 位置：`profiles/*.json`，schema 见 `config/schema/runtime_profile.schema.json`
- 内容：target（Android/ABI/设备）、runtime（Engine/VM/AOT）、**offsets**（flag/cid，明确标注"仅适用当前二进制"）、capabilities、evidence
- 当前档案：`localsend-arm64.json`（LocalSend / Dart VM 3.11.5，arm64-v8a）、`billd-arm64.json`（BilldDesk / Dart VM 3.10.8，arm64-v8a）

### 2. Capability Registry（能力注册表）

不只记录"能不能调用"，还记录**为什么**、依据哪次实验、证据在哪。

- 位置：`config/capability_registry.json`
- 每条能力含：`status`（verified / limited / unsupported / untested）、`evidence`（实验编号 + commit）、`reason`、`constraint`
- CLI：`python faee_cli.py capabilities`

### 3. Execution Pipeline（执行流水线）

把人工流程阶段化。E14 定义的 **7 个阶段**，每阶段都有**独立输入、输出、错误状态、证据记录**：

```
┌─────────────────────────────────────────────────────────────────┐
│ 01 Environment Detection   输入: profile id + 设备 serial       │
│    识别设备/ABI/VM/Engine/AOT   输出: verified 环境 + 指纹比对   │
│                                  错误: 设备离线/指纹不符         │
├─────────────────────────────────────────────────────────────────┤
│ 02 Runtime Discovery       输入: 已验证环境 + 目标名子串        │
│    发现 Library/Closure/Function 输出: 候选 Closure 清单         │
│                                  错误: 无匹配候选               │
├─────────────────────────────────────────────────────────────────┤
│ 03 Signature Analysis      输入: 候选 Closure                   │
│    解析参数数量/类型/命名参数  输出: Signature + VM 权威 Found 行 │
│                                  错误: 签名解析失败              │
├─────────────────────────────────────────────────────────────────┤
│ 04 Capability Check        输入: Signature + Registry + Profile │
│    判断调用条件与环境限制      输出: 可调用/不可调用 + 原因       │
│                                  错误: 不可调用（命名参数/flag）  │
├─────────────────────────────────────────────────────────────────┤
│ 05 Execution               输入: 候选 + 实参 + flag 决策         │
│    经合法路径执行真实 Closure  输出: 返回对象 + agent 日志        │
│                                  错误: agent 非零退出/abort      │
├─────────────────────────────────────────────────────────────────┤
│ 06 Result Decoding         输入: 返回对象（合法 Handle 持有）    │
│    只读解析返回值与对象字段    输出: {category,scopes,breaking,text}│
│                                  错误: 字段未解码/剪枝阻断        │
├─────────────────────────────────────────────────────────────────┤
│ 07 Validation              输入: 解码字段 + 源码推导预期        │
│    逐字段对比，生成证据报告    输出: passed + 逐字段差异 + 证据   │
│                                  错误: 语义不符（字段级）         │
└─────────────────────────────────────────────────────────────────┘
```

**硬约束**：任一阶段失败即停止，后续阶段标记 `skipped`（带原因）；最终报告 `passed` 仅当**所有 7 阶段均 ok**。绝不允许某步失败后仍输出"看似成功"的结果。

**实现程度**：7 阶段流水线已在 E14.1（`c017466`）落地，`_parseEntry` 为端到端样板；E14.2/3（`fe29f57`）补齐错误分类法与证据报告。任一阶段失败即停止、后续阶段标记 skipped，最终 `passed` 仅当 7 阶段全 ok。详见 `flutter-aot-inspector/docs/E14.1_TASK.md`。

---

## 目录结构

```
flutter-aot-inspector/
├── README.md                 English 版
├── README.zh-CN.md           本文件（简体中文）
├── CHANGELOG.md              版本变更与已知限制
├── LICENSE                   MIT 许可证
├── faee_cli.py               统一 CLI 入口
├── requirements.txt          依赖（当前零三方依赖）
│
├── common/                   公共基础设施
│   ├── logging.py            统一结构化日志
│   └── result.py             统一结果模型（含证据引用）
│
├── host/                     Host 控制端：设备连接、命令调度、结果管理
│   └── device.py             adb 设备封装
│
├── agent/                    目标进程交互：VM API、内存读取、合法调用
│   └── bridge.py             faee_host agent 二进制调用封装（只读薄封装）
│
├── runtime/                  Dart VM / Flutter Engine 版本与运行时适配
│   ├── profile.py            Runtime Profile 加载与校验
│   ├── detect.py             环境识别（当前由 profile 提供，后续自动探测）
│   ├── ndk_tools.py          Android NDK 工具链自动探测（去硬编码）
│   ├── profile_builder.py    APK → profile 自动画像
│   └── deployer.py           一键部署编排（画像→变体→编译→推送→冒烟）
│
├── discovery/                Library / Closure / Function / 对象发现
│   └── scanner.py            候选发现接口（对接 e10sig / e9closure）
│
├── analysis/                 签名解析、对象布局、调用条件分析
│   └── signature.py          签名解析（对接 e10sig 输出）
│
├── execution/                参数构造、调用调度、返回结果管理
│   └── pipeline.py           Execution Pipeline（阶段化编排）
│
├── validation/               结果验证、回归测试、证据记录
│   ├── semantic.py           字段级语义验证
│   ├── regression.py         四路基线回归
│   └── test_runner.py        统一测试入口（离线 + 可选 e2e）
│
├── config/                   配置与 schema
│   ├── capability_registry.json        能力注册表（状态 + 证据 + 原因）
│   └── schema/
│       ├── runtime_profile.schema.json
│       └── capability_registry.schema.json
│
├── profiles/                 App 与运行环境配置档案
│   ├── localsend-arm64.json  LocalSend 档案（E13 真实数据）
│   └── billd-arm64.json      BilldDesk 档案（E15 真实数据）
│
├── experiments/              实验基线索引（不复制原始日志，只登记指针）
│   ├── README.md
│   └── baseline_manifest.json
│
├── docs/
│   ├── ARCHITECTURE.md       架构设计文档
│   ├── QUICKSTART.md         从零上手（新人入口）
│   └── assets/
│       ├── logo.svg          项目 Logo（原创）
│       └── workflow.svg      工作流图（APK → 语义验证）
│
└── tests/
    └── test_smoke.py         离线自检（不依赖设备）
```

### 模块归属与依赖方向

按职责分层，每层只依赖下层，禁止反向引用与跨层调用：

| 层 | 模块 | 职责 | 明确不做 |
|---|---|---|---|
| L0 基础设施 | `common` | 日志、结果模型 | 不含业务语义 |
| L1 设备 | `host` | adb 连接、命令下发 | 不懂 Dart/VM |
| L2 进程交互 | `agent` | stage→命令行映射、stdout 解析 | 不碰对象内存、不实现 VM 逻辑 |
| L2 环境 | `runtime` | Profile 加载、环境识别、能力查询 | 不执行函数 |
| L3 领域 | `discovery` / `analysis` | 候选发现、签名与调用条件判断 | 不执行函数 |
| L3 领域 | `validation` | 语义验证、基线回归 | 不改对象 |
| L4 编排 | `execution` | 7 阶段流水线编排 | 不实现具体 VM 操作 |
| L5 入口 | `faee_cli` | 命令分发 | 不含业务逻辑 |

**依赖方向**（单向箭头 = 允许调用，禁止反向）：

```
faee_cli (L5)
    ↓
execution (L4)  ──────────────┐
    ↓                          │
discovery / analysis / validation (L3)
    ↓                          │
agent / runtime (L2)  ─────────┘
    ↓
host (L1)
    ↓
common (L0)
```

- `agent` 是**唯一**与 `faee_host` 进程交互的模块，上层只见 Python 对象。
- `runtime` 提供 Profile 与能力查询，`execution` 的 flag 决策必须经它，不得硬编码偏移。
- 配置（`config/`、`profiles/`）与 schema 是数据，不参与代码依赖，只被 L2 读取。

详见 [`flutter-aot-inspector/docs/ARCHITECTURE.md`](flutter-aot-inspector/docs/ARCHITECTURE.md)。

---

## 开发路线图

| 阶段 | 内容 | 状态 |
|---|---|---|
| P0 | 项目骨架、模块边界、统一接口、日志与配置系统 | ✅ 已完成（a00b4bb） |
| E13 | LocalSend 自有业务函数字段级语义验证 | ✅ 已完成（66fd151） |
| E14 | 第一个正式执行工作流（扫描→识别→签名→调用→验证自动化） | ✅ 已完成（E14.1=c017466 / E14.2+E14.3=fe29f57）：7 阶段流水线 + 错误分类 + 证据报告 |
| E15 | 第二个 App 验证（至少完成对象发现与签名分析） | ✅ 已完成（3c47059）：BilldDesk v0.659.0 / Dart 3.10.8，172 对象 + 172 签名；通用偏移自动定位（`flutter-aot-inspector/docs/E15_UNIVERSAL_LOADER.md`） |
| E16 | 全面环境建设（多设备/Engine/Dart/ABI/AOT 适配） | ✅ 已完成（边界内）：5 版本静态识别矩阵 5/5、engine_probe 可达性判据、host_variant 分级降级、3.14.0 真机判定为结构性不支持（缺配套 libapp.so + vm_isolate/null_sentinel 重构，未伪造绕过）。**边界**：仅 arm64 单设备、动态层只 BilldDesk/LocalSend 两 App 验证（`flutter-aot-inspector/docs/E16_VERSION_MATRIX.md`） |
| E17 | 正式版本（部署、诊断、错误处理、自动化测试、文档） | ✅ 已完成：`profile-build`（APK→画像）+ `deploy`（画像→变体→编译→推送→e3 冒烟，真机 5/5 通过）+ `test`（离线 23/23、含 e2e 32/32）+ 结构化诊断输出 |

### 工程化启动 ≠ 正式版本完成（必须区分）

**"可以进入正式工程开发" 与 "满足全部工程化启动门槛" 是两件事，不得混为一谈：**

| 维度 | 状态 |
|---|---|
| 正式工程开发是否已启动 | ✅ 已启动（P0 骨架完成） |
| 工程化启动四项门槛是否全部满足 | ✅ 已满足（4/4） |

**工程化启动四项门槛**（用户定义）：

1. E13 完成 —— ✅ 已完成（66fd151）
2. E14 流水线形成（一条命令完成已验证流程）—— ✅ 已完成（c017466 + fe29f57）
3. 第二个 App 完成对象发现与签名分析 —— ✅ 已完成（E15：BilldDesk Dart 3.10.8，172 对象 + 172 签名，3c47059）
4. 实验基线可自动回归，重构不破坏已验证能力 —— ✅ 已完成（四路基线回归 + host 变体不改原文件）

不要求第二个 App 已实现全部调用能力（E15 只要求发现 + 签名分析）。

**结论**：工程化启动四项门槛全部达成。E16（静态识别矩阵 + 3.14.0 边界判定）与 E17（部署/诊断/测试/文档）亦已完成，可发布 **v1.0.0**。

---

## Limitations

**发布边界（必须随版本声明，不得夸大）**：

- 平台：仅 arm64-v8a / 单设备（Seeker, Android 16）实测；多 ABI/多设备未验证。
- 动态层：仅 LocalSend 3.11.5 与 BilldDesk 3.10.8 完成启动链；Dart 3.0.6/3.7.2/3.14.0 只做静态识别。
- 3.14.0：结构性不支持（缺配套 libapp.so + vm_isolate/null_sentinel 重构），未伪造绕过。
- 能力限制：命名参数不支持、getter receiver 未测；第二 App（LocalSend）已支持函数发现、真机 truth 采集、快照回放与 **AOT 叶子函数端到端 truth**（4/4 矩阵：`_emptyPatterns`、`_emptySymbols`、`_sl_rule`、`_newEmpty`，返回对象逐字段一致），但**不支持**含 JIT/运行期生成代码的端到端 truth（E38 边界）。4/4 矩阵绑定原验证设备，**不宣称跨设备/跨 OS 版本通用**（Pixel 6 / Android 13 回放会撞上 `br x17` PLT→JIT 边界，现已自动标注 `E38_JIT_BOUNDARY`），详见 `docs/POSITIONING.md` §8–§10 与 `docs/U9_ACCEPTANCE.md`。
- 真实加密/哈希原语还原：LocalSend 的 `SystemHash.hash2–hash5` 经静态定位（24/24 差分验证）后**端到端还原 40/40**——Python 参考 = Unicorn 离线执行 = 真机 AOT 逐值一致，Pixel 6 上同样通过。详见 `docs/CRYPTO_E2E.md`。
- **闭源样本黑盒还原 40/40**：商业闭源 App BilldDesk（RootLibrary=`Rbi`）的哈希原语，真机 AOT 直调 = 唯一真值，Unicorn 离线执行逐值对齐，**不引用任何源码/参考实现**。详见 `docs/CRYPTO_BLACKBOX.md`。
- 详见 `CHANGELOG.md` 与 `flutter-aot-inspector/docs/E16_VERSION_MATRIX.md`。

---

## 内部治理

### 精力分配（用户 2026-12-02 决策）

- 30% 底层实验突破（E14 之后继续 P1/P2/第二 App）
- 50% 正式项目构造（本骨架 → E14 执行流水线）
- 20% 环境识别与兼容设计（Profile / Capability 抽象）

### 与证据基线的关系

- 原始实验代码：`host/faee_host/faee_host.c`（169KB，E1–E13 累积，冻结）
- 原始日志：`host/*_raw.log`、`host/e13_*.log`
- 实验记录：`实验记录.md`
- 本骨架只通过 `agent/bridge.py` **按 stage 调用**已有 agent 二进制，不复制、不重写、不重构其逻辑。
- 基线 commit：`c56f341`（E10+E11 稳定基线）、`66fd151`（E13 当前 HEAD）。
