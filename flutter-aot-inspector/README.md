# flutter-aot-inspector

Flutter/Dart AOT 独立执行与运行时分析框架（正式工程化实现）。

本项目把 `FAEE_P0` 仓库中 E1–E13 系列实验验证过的能力，封装为可复用、可配置、可回归的工程模块。**实验代码是证据基线，本项目是工程化实现，两者分离，互不覆盖。**

---

## 一、定位与原则

### 三层能力（已分层坐实，不可合并表述）

| 层级 | 结论 | 首次达成 |
|---|---|---|
| ① 让 Dart VM 执行真实 Closure | 通过 | E9.3 / E11 |
| ② 让 LocalSend 自有解析器在 AOT 中运行并产出对象 | 通过 | E12 |
| ③ 理解返回值并独立验证其业务语义 | 通过 | E13 |

**尚未验证**：P1 命名参数、P2 getter receiver、跨 App 通用性。不得提前宣布完成。

### 五条不可越界原则

1. **不伪造**：不构造假的 Closure / Function / receiver / signature / kind_tag / 入口点。
2. **不篡改**：不修改 AOT 快照中的对象、签名、元数据，不补被裁剪的字典条目。
3. **不改基线**：`../host/faee_host/faee_host.c` 是证据基线，一行不改；现有 stage 行为不变。
4. **配置化环境**：BSS 偏移、cid、flag 等二进制相关常量写入 `profiles/`，不散落在代码里。
5. **先封装后迁移**：先薄封装 + 回归通过，再逐步把能力迁入模块；不追求一次性重写。

### 精力分配（用户 2026-12-02 决策）

- 30% 底层实验突破（E14 之后继续 P1/P2/第二 App）
- 50% 正式项目构造（本骨架 → E14 执行流水线）
- 20% 环境识别与兼容设计（Profile / Capability 抽象）

---

## 二、目录结构

```
flutter-aot-inspector/
├── README.md                 本文件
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
│   └── detect.py             环境识别（当前由 profile 提供，后续自动探测）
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
│   └── regression.py         四路基线回归
│
├── config/                   配置与 schema
│   ├── capability_registry.json        能力注册表（状态 + 证据 + 原因）
│   └── schema/
│       ├── runtime_profile.schema.json
│       └── capability_registry.schema.json
│
├── profiles/                 App 与运行环境配置档案
│   └── localsend-arm64.json  LocalSend 档案（E13 真实数据）
│
├── experiments/              实验基线索引（不复制原始日志，只登记指针）
│   ├── README.md
│   └── baseline_manifest.json
│
├── docs/
│   └── ARCHITECTURE.md       架构设计文档
│
└── tests/
    └── test_smoke.py         离线自检（不依赖设备）
```

**依赖方向**（单向，禁止反向引用）：

```
faee_cli
  → execution → discovery / analysis / validation → agent / runtime → host → common
```

---

## 三、三个核心系统

### 1. Runtime Profile（环境档案）

每个 App / 二进制组合一份档案，把"特定二进制的硬编码"变成"环境能力描述"。

- 位置：`profiles/*.json`，schema 见 `config/schema/runtime_profile.schema.json`
- 内容：target（Android/ABI/设备）、runtime（Engine/VM/AOT）、**offsets**（flag/cid，明确标注"仅适用当前二进制"）、capabilities、evidence
- 当前档案：`localsend-arm64.json`（Dart VM 3.11.5，arm64-v8a）

### 2. Capability Registry（能力注册表）

不只记录"能不能调用"，还记录**为什么**、依据哪次实验、证据在哪。

- 位置：`config/capability_registry.json`
- 每条能力含：`status`（verified / limited / unsupported / untested）、`evidence`（实验编号 + commit）、`reason`、`constraint`
- CLI：`python faee_cli.py capabilities`

### 3. Execution Pipeline（执行流水线）

把人工流程阶段化：

```
接入 App → 识别环境 → 扫描真实对象 → 发现候选函数 → 解析签名
  → 判断调用条件 → 执行真实函数 → 解析返回值 → 验证业务结果 → 生成报告
```

当前实现为**接口骨架 + 已验证路径的可调用封装**；完整自动化在 E14 落地。

---

## 四、快速开始

```bash
cd flutter-aot-inspector

# 离线自检（不依赖设备）
python tests/test_smoke.py

# 查看能力注册表
python faee_cli.py capabilities

# 查看 LocalSend 环境档案
python faee_cli.py profiles localsend-arm64

# 实测环境与 profile 对照（含二进制指纹校验）
python faee_cli.py verify

# 设备在线时：跑四路基线回归
python faee_cli.py regress

# 端到端：扫描→签名→调用→解码→语义验证（九组源码用例）
python tests/e2e_validate.py
```

CLI 输出的每条结果都携带 `evidence`（实验编号 + commit），便于回溯到 `../实验记录.md` 与 `../host/*_raw.log`。

---

## 四·补 P0 骨架验收结果（2026-12-02 实跑）

| 验证项 | 结果 |
|---|---|
| 离线自检 `tests/test_smoke.py` | **13/13 通过** |
| 环境识别 `verify` | Android 36 / arm64-v8a / Seeker 与档案一致；`libflutter.so`、`libapp.so` SHA-256 均匹配 |
| 四路基线回归 `regress` | E6-PASS / E8.1-PASS / E9.1 `81207` / E11 `EN_US` 全过 |
| 端到端九组 `e2e_validate.py` | **9/9 通过**（feat/fix/security/未知前缀/breaking/scopes/perf/i18n/docs），逐字段与源码预期一致 |
| 基线完整性 | `../host/faee_host/faee_host.c` 未改动；既有 stage 行为不变 |

工程层在封装中修正了三处**解析层**问题（不改 agent）：

1. `e10sig` 数据行有 9 个数字列，正则少匹配一列导致发现阶段崩溃。
2. `category` 的 index 是 **int32 原始值**（0/1/2/3/4）；agent 的 `SmI=` 行只在偶数时打印且输出 `value>>1`（会把 other=4 误读成 2）。改从 `slots` 行的 `+0x08` 原始 hex 读取。
3. `scopes` 的底层 Array 有 null 容量余量，必须按 `GrowableObjectArray.length` 截断。

这三处都补进了离线自检用例，防止后续回归。详细报告见 `e2e_validation_report.json`。

---

## 五、开发路线图（用户定义）

| 阶段 | 内容 | 状态 |
|---|---|---|
| P0 | 项目骨架、模块边界、统一接口、日志与配置系统 | **本阶段** |
| E13 | LocalSend 自有业务函数字段级语义验证 | ✅ 完成（66fd151） |
| E14 | 第一个正式执行工作流（扫描→识别→签名→调用→验证自动化） | 待开始 |
| E15 | 第二个 App 验证（至少完成对象发现与签名分析） | 待开始 |
| E16 | 全面环境建设（多设备/Engine/Dart/ABI/AOT 适配） | 待开始 |
| E17 | 正式版本（部署、诊断、错误处理、自动化测试、文档） | 待开始 |

**工程化启动门槛**（用户定义，四项）：E13 完成 ✅ / E14 流水线形成 / 第二个 App 完成对象发现与签名分析 / 实验基线可自动回归。不要求第二个 App 已实现全部调用能力。

---

## 六、与证据基线的关系

- 原始实验代码：`../host/faee_host/faee_host.c`（169KB，E1–E13 累积，冻结）
- 原始日志：`../host/*_raw.log`、`../host/e13_*.log`
- 实验记录：`../实验记录.md`
- 本骨架只通过 `agent/bridge.py` **按 stage 调用**已有 agent 二进制，不复制、不重写、不重构其逻辑。
- 基线 commit：`c56f341`（E10+E11 稳定基线）、`66fd151`（E13 当前 HEAD）。
