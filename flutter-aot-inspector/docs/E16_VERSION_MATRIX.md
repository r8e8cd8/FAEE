# E16 跨 Dart 版本样本矩阵验证

> 记录时间：2026-12-03 00:30
> 目标：在 5 个跨度不同的 Dart 版本上验证 E15 通用加载工具链（engine_probe + symbol_resolver）
> 的泛化能力，暴露版本相关的结构差异，为 E16 全面环境适配取证。

## 1. 样本选择

用户要求「一共 5 个样本，加之前两个」。最终样本覆盖 **Dart 3.0.6 → 3.14.0**（跨 14 个 minor）：

| Dart 版本 | Flutter | 来源 | 符号包 | stripped so |
|---|---|---|---|---|
| 3.0.6 | 3.10.6 | 官方 GCS 新采 | 10.6 MB | 9.7 MB |
| 3.7.2 | 3.29.3 | 官方 GCS 新采 | 39.1 MB | 11 MB |
| 3.10.8 | 3.38.9 | BilldDesk（已有） | 36.7 MB | 7.8 MB |
| 3.11.5 | 3.41.9 | LocalSend（已有） | 37.2 MB | 10.6 MB |
| 3.14.0 | 3.50.1 | 官方 GCS 新采 | 41.2 MB | 11 MB |

新样本构造方式：从官方 `symbols.zip` 解压带符号 `libflutter.so`，用 `llvm-strip --strip-all`
生成 stripped 版本，模拟真实 App 中的 so（体积 9.7–11 MB，与 BilldDesk 7.8 MB / LocalSend 10.6 MB 同量级）。
这样无需真机 APK 即可验证工具链的纯静态识别能力。

## 2. 验证结果总览

| Dart | engine revision 识别 | VM API | flag 符号 | 结论 |
|---|---|---|---|---|
| 3.0.6 | ✅ cdbeda788a29（verified） | 31/32（缺 `Dart_CurrentIsolate`） | 5/5 | 通过（1 项 API 缺失，结构性） |
| 3.7.2 | ✅ cf56914b326e（verified） | 32/32 | 5/5 | 通过 |
| 3.10.8 | ✅ 587c18f873b8（verified） | 32/32 | 5/5 | 通过 |
| 3.11.5 | ✅ 42d3d75a56ef（verified） | 32/32 | 5/5 | 通过 |
| 3.14.0 | ✅ 4d35714800b9（verified） | 32/32 | 2/5 | 通过（3 项 flag 结构性缺失） |

**engine revision 识别 5/5 正确**，跨 14 个 Dart minor 验证通过。

## 3. 发现与修复

### 3.1 【已修复】engine_probe 的 revision 选择缺陷（E16 P1）

**问题**：原实现用「取第一个 revision + 硬编码黑名单（3 个 hash）」选 engine commit。
在 Dart 3.0.6 上实证失效：so 含两个候选 `0d31aa1f...`（噪音）和 `cdbeda788...`（真值），
原逻辑取第一个 `0d31aa1f...` → 符号包 URL 404。

**修复**：改为「符号包可达性验证」——对每个候选 revision 向官方 GCS 发 HEAD 请求，
返回 200 的才是真 engine commit。实测：
- `0d31aa1f...` → 404（噪音）
- `cdbeda788...` → 200（真值）

这是不依赖任何预置 hash 名单的通用判据。新增 `--verify` 开关，5 个版本全部验证通过。

### 3.2 【结构性边界】Dart 3.0.6 缺 `Dart_CurrentIsolate`

3.0.6 的 VM 符号表中只有 `Dart_CurrentIsolateGroupData`，无 `Dart_CurrentIsolate`。
这是 Dart API 在 3.0→3.3 之间的真实变化，不是工具 bug。`symbol_resolver` 正确标注为 missing（31/32）。
**影响**：如果 host 变体逻辑依赖 `Dart_CurrentIsolate`，3.0.6 无法提供该偏移。

### 3.3 【结构性边界】Dart 3.14.0 缺 3 个 flag 符号

3.14.0 的符号表中：
- `FLAG_interpret_irregexp`（`_ZN4dart23FLAG_interpret_irregexpE`）**完全消失**
- `Dart::vm_isolate_`（`_ZN4dart4Dart11vm_isolate_E`）**完全消失**
- `dart::Object::null_`（`_ZN4dart6Object5null_E`）**完全消失**（只剩 `dart::bin::CObject::null_`，
  这是不同命名空间的另一符号，不可混淆）

这是 Dart VM 3.11→3.14 的内部重构，不是工具 bug。symbol_resolver 精确保留 2/5（precompiled_mode +
flags_initialized），不做模糊匹配，避免把 `CObject::null_` 误当 `Object::null_`。
**影响**：
- `regexp_interpret_config` 能力在 3.14.0 上无对应 flag，E12 的 RegExp 规避方案不适用；
- host 变体生成时若 profile 缺这三个 offset，需能优雅降级（P4 待办）。

## 4. 证据

- 版本矩阵原始数据：`../analysis/matrix_results.json`
- 版本→engine revision 映射：`../analysis/version_matrix.json`
- 各版本符号库：`../analysis/sym_*/libflutter.so`、`../analysis/symbols_3108/libflutter.so`
- 各版本 stripped so：`../analysis/stripped_*/libflutter.so`
- engine_probe 源码：`../runtime/engine_probe.py`（已含 `--verify` 修复）

## 5. 对 E16 后续工作的指引

本轮验证了「静态识别层」的泛化能力（engine_probe + symbol_resolver）。**未验证**「动态启动层」
（host 变体在 3.0.6 / 3.7.2 / 3.14.0 上能否 `Dart_Initialize` 成功并跑 e9closure/e10sig），
因为新采样本只有官方 engine so，没有对应的真实 App `libapp.so`。

下一步（按 E16 优先级）：
1. **P1 已完成**：revision 验证式判定已落地。
2. **P4**：host_variant.py 需支持 profile 缺 offset 时的降级（3.14.0 场景），
   并对 `Dart_CurrentIsolate` 缺失（3.0.6 场景）给出明确错误而非崩溃。
3. **动态层取证**：若要验证 3.0.6/3.7.2/3.14.0 的真实启动，需为每个版本找一个真实 Flutter App
   APK 并提取 `libapp.so` + `libflutter.so`，再走 e3/e9closure/e10sig。
4. **P2**：对象布局/cid 常量的版本适配（本轮未触及，但 3.14.0 的结构变化提示这可能是下一个风险点）。

## 6. host_variant.py 降级能力（E16 P4，已实现）

针对 3.14.0 缺 flag / 3.0.6 缺 `Dart_CurrentIsolate` 的场景，修复 `host_variant.py`：

1. **适用性校验去硬编码**：原 `build_offset_map()` 写死 `"3.10.8"` / `"BilldDesk"` 作为
   `require_applicability` 提示，换 App/版本必然失败。改为从 profile 自身
   (`runtime.dart_vm` + `app.name`) 派生提示关键词，逐 offset 交叉校验 `applies_to`。
2. **偏移分级**：
   - 必需（缺失即拒绝）：32 VM_SYMS + 4 APP_SYMS + `flags_initialized` +
     `flag_precompiled_mode` + `vm_isolate` + `null_sentinel`。
   - 可选（缺失即降级）：`flag_interpret_irregexp`（仅 RegExp 规避用，默认关闭）。
3. **降级行为**：可选偏移缺失时保留基线值不替换，在生成源码顶部注入
   `[FAEE-DERIVED] 能力降级声明` 注释，CLI 输出 `能力降级 N 项`；对应能力明示不可用。
4. **结构化拒绝**：必需偏移缺失抛 `VariantError`，明确列出缺失项与影响，退出码 1，
   不产出坏文件，原 `faee_host.c` 未改动。

三场景实测：
- 完整 profile（billd-arm64）→ 正常生成，diff 103 行（与修复前一致）；
- 缺 `flag_interpret_irregexp`（模拟 3.14.0）→ 降级生成，86K ELF 编译通过；
- 缺 `vm_isolate`（模拟结构缺口）→ 结构化拒绝，退出码 1，无坏文件。

## 7. 3.14.0 真机判定（2026-12-03 09:10，设备在线实测）

设备 Seeker / Android 16 / arm64-v8a 在线，先跑 BilldDesk e3 回归确认环境正常
（指纹校验 → Dart_Initialize 返回 NULL → isolate 创建 → runnable 全通过）。随后对 3.14.0 做判定，
**结论：结构性不支持，无法在不伪造的前提下真机验证**。三重独立证据：

1. **无配套 App 二进制**：3.14.0 样本只有官方 engine `libflutter.so`，没有真实 App 的
   `libapp.so`。而 e3 启动链（`faee_host.c:1360-1381`）必须 `dlopen` 真实 `libapp.so`
   取 4 个 AOT 快照符号（APP_SYMS）并喂给 `Dart_Initialize` / `Dart_CreateIsolateGroup`。
   没有真实 App 快照就无法启动，且不能伪造快照（违反「不伪造」红线）。
2. **缺 2 个必需符号**：`llvm-nm` 实证 3.14.0 只有 `flag_precompiled_mode` +
   `flags_initialized` 两个 flag；`vm_isolate`（`Dart::vm_isolate_`）、`null_sentinel`
   （`dart::Object::null_`）在 Dart 3.11→3.14 内部重构中消失（只剩不同命名空间的
   `dart::bin::CObject::null_` / `api_null_`，不可混用）。这两个在 host_variant 分级里是
   **必需项**，缺失即结构化拒绝，变体根本生成不出来——不是降级能覆盖的。
3. **DART_INIT_FIRST32 指纹随版本变化**：即使强行补偏移，指纹校验也不会过。

**处理方式**：不伪造、不硬凑、不宣称跑通。3.14.0 明确标为静态识别通过、动态不支持。
若有朝一日要支持，前提是先找到**真实 Dart 3.14.0 App 的 APK**（提取配套 libapp.so），
再解决 vm_isolate/null_sentinel 在 3.14 上的新定位方式——这是独立的研究任务，不在 E16 范围。

## 8. 边界声明

- 本轮只验证工具链的**静态识别 + 变体生成**（版本、revision、偏移解析、降级），未做真机动态执行。
- 不宣称 3.0.6 / 3.7.2 / 3.14.0 已完成对象发现或签名分析（无 App libapp.so，未跑）。
- 降级变体只做过编译验证，未在真机运行（保留的基线 flag 值在 3.14.0 上指向错误地址，
  故降级能力明确标注不可用，禁止依赖）。
- 3.14.0 真机判定见第 7 节：结构性不支持，非设备/工具 bug。
- 所有偏移带 `applies_to` + `evidence` 的约束继续遵守。
- `faee_host.c` 未改动。
