# Changelog

本项目把 `FAEE_P0` 仓库 E1–E13 实验验证的 Flutter AOT 独立执行能力，工程化为可复用框架。
版本遵循语义化版本；每个能力状态以 `config/capability_registry.json` 为准（含证据与 commit）。

---

## v1.2.0 — 2026-12-04（FAEE-Unidbg 完整框架）

将 U1–U8 验收成果与 E30–E38 真机/离线实验整合进可发布版本，并明确 JIT 方法边界。

### 新增与验收

- **U1–U8 全部完成**：ARM64 独立执行、Flutter SO 加载、真实 Dart 对象恢复、真实函数执行、参数/返回值校验、断点单步、调用链/内存追踪、静态分析联动；验收文档见 `docs/U*_ACCEPTANCE.md`。
- **E30 金标准**：真机 E25/E26 完整快照现场驱动 LocalSend `ddg` wrapper，与真机 truth **18/18 逐值一致**。
- **E34–E37 断点恢复**：卡点现场寄存器/栈/对象窗口 dump 与离线恢复，推进到 **6151 条**；大区 bulk 预映射把 32/64MB ISO 映射从分钟级降到秒级。
- **调试器与对象观察**：`FaeeDebugger`、断点管理、调用跟踪、内存查看、寄存器快照、Dart 对象 viewer；Maven **32/32**。
- **版本隔离**：`gen_probe_config.py` 从符号表自动生成 `faee_probe_config.h`，BilldDesk 3.10.8 / LocalSend 3.11.5 双 Profile 共存，不再写死 App 地址。
- **加密/哈希原语端到端还原 40/40**：LocalSend `SystemHash.hash2–hash5` 由 E18e 静态定位（24/24 差分），Python 参考 = Unicorn 离线执行 = 真机 AOT 逐值一致；纯叶子 AOT 不受跨设备 JIT 边界影响，Pixel 6 同样通过。入口 `py -3.12 unicorn_poc/crypto_e2e.py`，详见 `docs/CRYPTO_E2E.md`。
- **闭源样本黑盒还原 40/40**：商业闭源 BilldDesk 的哈希原语，真机 AOT 直调 = 唯一真值，Unicorn 离线执行逐值对齐，不引用源码/参考实现；入口 `py -3.12 unicorn_poc/crypto_blackbox.py`，详见 `docs/CRYPTO_BLACKBOX.md`。

### 已知边界（发布必须声明）

- **E38**：Dart JIT 按运行时 profile 动态生成，含 JIT 的长函数**不能用一次快照离线端到端重放**。端到端 truth 只承诺 AOT 静态代码函数；JIT 函数走「真机断点现场恢复 → 离线重放 → 需要时回真机再抓」的迭代调试。
- **U9 已完成（AOT 叶子口径）**：`_parseEntry` 确实受 JIT 边界限制；改选零值参数 AOT 闭包，真机 truth 与 Unicorn 从真机现场恢复后的返回值逐字段一致，**4 个目标矩阵 4/4**（`_emptyPatterns` cid=86、`_emptySymbols` cid=86、`_sl_rule` cid=10327、`_newEmpty` cid=88）。复现入口 `py -3.12 unicorn_poc/u9_e2e.py --matrix`（`--aggregate-only` 可离线汇总）。矩阵绑定原验证设备，不宣称跨设备/跨 OS 版本通用；跨设备 PLT→JIT 边界由 `e34_trap_restore.py` 自动标注 `E38_JIT_BOUNDARY`。
- 回归：E25 9/9、E26 7/7、E30 18/18、Maven 32/32。

## v1.1.1 — 2026-12-03（sandbox 真机验证修复）

v1.1.0 首次真机全链验证暴露三个问题，均已修复并在设备上复验通过：

- **`sandbox --deploy` 传参错误**：把 profile **id** 传给期望**路径**的 `_do_deploy`，
  部署分支会用错文件。现在在 `cmd_sandbox` 里显式把 id 映射为
  `profiles/<id>.json` 路径，并在文件缺失时给出结构化错误与提示。
- **扩展 stage 注入顺序反了**：`build_variant` 原顺序是「先替换常量、后注入片段」，
  导致片段里的 `NULL_SENTINEL` 仍为 3.11.5 基线值 `0x0aea1d0`；
  BilldDesk（3.10.8）应为 `0xab6e78`，真机 `e21dump` 在 host 自身代码
  `pc=…604 / lr=…5ec` 处 SEGV。现改为「先注入、后替换」，所有声明统一按 profile 替换。
- **离线断言被前导零骗过**：原 `assertNotIn("0xaea1d0")` 无法识别片段里的
  `0x0aea1d0`。改为逐值解析所有 `NULL_SENTINEL` 声明，断言集合等于 profile 值。

### 复验

- 离线回归 18/18 通过（含新增的逐值断言用例）。
- 真机 `SM02G40619126048`（BilldDesk v0.659.0）全链重跑：
  **deploy ✅ · dump ✅ · decode ✅ · replay ✅（3/3）**；
  重新生成的变体中 8 处 `NULL_SENTINEL` 全部为 `0xab6e78`，基线值 0 处。
  证据：`analysis/sandbox_billd/sev.log`（崩溃现场）、`host_disasm.txt`（反汇编定位）、
  `dump_*.log` 与 `sandbox_report.json`（修复后全链）。

## v1.1.0 — 2026-12-03（sandbox：E21/E22 闭环工程化）

把实验 E21/E22 的"真机 dump → 离线 decode → Unicorn 重放"最小闭环封装为一条
CLI 命令（`sandbox`），并补齐 L1（工具性可用）的三件事之一；基线
`faee_host.c` 仍然一行未改（`tests/test_sandbox.py` 有基线不含 e21dump 的断言）。

### 新增

- **`sandbox` 子命令**（`sandbox/` 包，四阶段流水线）：
  1. *deploy*（可选）：复用 `deploy` 主体，host 变体现在自动注入扩展 stage；
  2. *dump*：真机 isolate 里创建真实 String 并只读 dump 对象头/slots
     （`runtime/stages/sandbox_dump.c`，偏移全部来自变体替换后的符号；
     非 ASCII 文本自动 hex 编码传递）；
  3. *decode*：离线按 AOT 布局独立还原（OneByteString cid=94 / TwoByteString cid=95），
     与真机 truth 逐字节比对；
  4. *replay*：对象重定位到 Unicorn HEAP，由 libapp.so 里**自动定位**的真实
     PP getter 机器码读出（定位后"写入值==读出值"自检，失败即拒绝），
     decode 值再与 truth 比对。
  任一阶段失败即停、后续 skipped（带阻断原因）；`passed` 仅当全链通过。
  设备不在线时可用 `--from-dump` 离线复核已有 dump 日志。
- **扩展 stage 注入机制**（`host_variant.inject_stages`）：片段放在
  `runtime/stages/*.c`，不含任何二进制专属常量；锚点缺失/重复注入即拒绝
  （fail-closed）。
- **离线回归**（`tests/test_sandbox.py`，18 项，接入 `test` 入口）：
  fixtures 用 E21 真机 dump 的原始日志（3 组，含中文 TwoByteString），
  覆盖 dump 解析/decode/stage 注入/PP getter 定位与真实机器码重放/
  四阶段失败语义；需要 unicorn 或本地 libapp.so 的用例显式 skip。
- **`--from-dump` / `--libapp` / `--out`** 产物落盘（dump 日志 + sandbox_report.json）。

### 验证结果

| 项 | 结论 | 证据 |
|---|---|---|
| 离线复核 3 组真机 dump（billd） | 全链 PASS，PP getter 自动定位 0x27dc38（91 候选自检通过） | `py faee_cli.py sandbox --profile billd-arm64 --from-dump ...` |
| 测试 | 离线 41/41（23 smoke + 18 sandbox） | `python faee_cli.py test` |
| profile-build 交叉核对（LocalSend） | 自动解析 41 项偏移 + 指纹与基线人工值逐项一致 | `analysis/autobuild_localsend/` |
| 变体交叉编译 | billd-arm64 / localsend-arm64 / localsend-auto 均 88,760B 编译通过 | NDK clang aarch64 |
| 跨二进制拒绝 | billd dump 配 LocalSend libapp.so 被 SHA-256 校验拒绝 | tests/test_sandbox.py |

### 边界（发布必须声明）

- sandbox 只解 String（cid 94/95）；重放的是真实 PP getter 机器码而非业务函数；
  不等于通用快照反序列化。
- **真机端到端（--deploy 全链）待设备接入后复验**：本次开发期间设备不在线，
  真机 dump / e21dump stage 的实机行为沿用 E21/E22 记录（3/3 PASS），工程化
  变体的实机冒烟未跑，不宣称已完成。
- 手写基线档案（localsend-arm64 / billd-arm64 原始版）不含 Dart API 偏移，
  `sandbox` 会给出结构化提示要求先用 `profile-build` 生成完整档案。

---

## Unreleased — 2026-12-03（对外分发准备）

让代码在别人的机器上也能跑起来，补齐"发布"的最后一公里：

- **去硬编码**：新增 `runtime/ndk_tools.py`，clang / llvm-nm 按
  `--ndk` → `ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT` → `ANDROID_HOME/ndk/*` → PATH
  自动探测；Windows 自动选 `.cmd` / `.exe` 包装器。移除所有 NDK 绝对路径。
  `profile-build` / `deploy` 均支持 `--ndk` / `--clang` / `--nm`。
- **profile 可分发**：自动画像不再写入本机 APK 绝对路径（只记文件名）；
  schema 补齐自动生成 profile 的字段并放宽 `device_model` 必填；
  两份已有 profile 的 `device_serial` 保留为证据字段，不作为运行前提。
- **LICENSE**：仓库根新增 MIT 许可证，明确使用 / 修改 / 分发权利。
- **文档**：新增 `docs/QUICKSTART.md`（从零上手：环境、NDK、设备、分析自己的 App、
  常见问题）；README 修正过时描述（23/23、E14 状态）并补新增文件索引。
- **验证**：自动探测工具链下真机一键部署 5/5 通过；离线自检 23/23。

## v1.0.0 — 2026-12-03

首个可发布版本。完成"通用加载任意 Flutter AOT App"的闭环：从 APK 自动画像到真机启动，
并固化跨版本能力边界。原证据基线 `../host/faee_host/faee_host.c` 全程字节未改。

### 新增

- **通用画像构建** `profile-build` / `runtime/profile_builder.py`：
  输入任意 arm64 Flutter APK，自动完成 so 提取 → engine_probe（联网验 revision）→
  官方 symbols.zip 下载（断点续传）→ symbol_resolver 解析 → 生成带
  `applies_to` + `evidence` 的 profile。以 BilldDesk 对照人工 profile，41 项偏移逐项一致。
- **一键部署** `deploy` / `runtime/deployer.py`：
  画像 → host 变体生成 → NDK clang 交叉编译 → adb 推送 → e3 冒烟，一条命令完成。
  真机（Seeker / Android 16 / arm64）5/5 步骤通过，e3 指纹/初始化/isolate/runnable 全绿。
- **统一测试入口** `test` / `validation/test_runner.py`：
  `python faee_cli.py test` 离线自检 23/23；加 `--e2e`（需设备）共 32/32。
- **结构化诊断**：CLI 异常输出 `reason` + `hint`（不臆造证据路径）。
- **host_variant 分级降级**：可选偏移（如 `flag_interpret_irregexp`）缺失时降级 + 顶部警示；
  必需偏移缺失则结构化拒绝，不产出坏文件；适用性校验关键词从 profile 自身派生，去硬编码。

### 验证结果

| 阶段 | 结论 | 证据 |
|---|---|---|
| Dart 版本识别 | 3.0.6 / 3.7.2 / 3.10.8 / 3.11.5 / 3.14.0，5/5 正确 | `analysis/matrix_results.json` |
| engine revision | 5/5 verified（GCS 符号包可达性判据） | 同上 |
| 第二 App（BilldDesk 3.10.8） | 172 Closure 去重 + 172 签名全解析 | `analysis/billd_e10sig.log` |
| 一键部署 e3 冒烟 | 5/5 步骤通过 | `docs/E16_VERSION_MATRIX.md` |
| 测试 | 离线 23/23；含 e2e 32/32 | `python faee_cli.py test --e2e` |

### 边界与已知限制（发布必须声明）

- **平台**：仅 arm64-v8a / 单设备（Seeker, Android 16）实测；多 ABI、多设备未验证。
- **Dart 版本动态层**：仅 3.11.5（LocalSend）与 3.10.8（BilldDesk）跑通启动链。
  3.0.6 / 3.7.2 / 3.14.0 只做静态识别，未做对象发现/签名分析（无配套 App 的 libapp.so）。
- **3.14.0**：结构性不支持。缺 `vm_isolate` / `null_sentinel`（Dart 3.11→3.14 内部重构，
  仅剩不同命名空间的 `CObject::null_`）+ 无配套 libapp.so；未伪造绕过。详见
  `docs/E16_VERSION_MATRIX.md` 第 7 节。
- **能力限制**（见 `config/capability_registry.json`）：
  - `named_arguments`：unsupported（公开 API 无 arg_names 参数）。
  - `getter_receiver`：untested（需真实 receiver）。
  - `official_api_invoke`：limited（AOT VerifyEntryPoint 依赖 has_pragma）。
  - `regexp_interpret_config`：limited（VM 级全局 flag，跨版本需重新定位）。
  - `business_semantics_validation`：仅 LocalSend `_parseEntry` 一函数闭环。
  - 第二 App 完整调用能力（closure_invoke / business_semantics）：untested。

### 不变量

- `../host/faee_host/faee_host.c` 字节未改；既有 stage 行为不变。
- 不伪造任何 Closure / 签名 / kind_tag / 入口点 / AOT 快照。
- 所有 offset 带 `applies_to` + `evidence`，禁止跨二进制照抄。

---

## 历史里程碑（v1.0.0 之前）

| 阶段 | commit | 内容 |
|---|---|---|
| E13 | `66fd151` | LocalSend 自有 `_parseEntry` 字段级语义验证（9 组四字段） |
| E14.1 | `c017466` | 7 阶段执行流水线 + 严格失败语义 |
| E14.2/3 | `fe29f57` | 错误分类法 + 证据报告自动生成 |
| E15 | `3c47059` | 第二 App BilldDesk 对象发现 + 签名分析 + 通用加载方案 |
| E16 | `47a76a2` / `e18989c` | 5 版本静态矩阵 + engine_probe 判据修复 / host_variant 分级降级 |
