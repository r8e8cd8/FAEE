# Changelog

本项目把 `FAEE_P0` 仓库 E1–E13 实验验证的 Flutter AOT 独立执行能力，工程化为可复用框架。
版本遵循语义化版本；每个能力状态以 `config/capability_registry.json` 为准（含证据与 commit）。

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
