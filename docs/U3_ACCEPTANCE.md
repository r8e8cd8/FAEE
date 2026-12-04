# U3 验收报告 — 接入现有 FAEE Dump，恢复真实 Dart 对象（2026-12-04）

## 验收结果

| 步骤 | 交付 | 结果 |
| --- | --- | --- |
| 7 统一 Dump 格式 | `snapshot/SnapshotManifest` / `SnapshotReader` / `MemoryRegion` / `SnapshotValidator` | ✅ 读取现有 dump（e25.snapshot/v1 + e26.objectgraph/v1），11 项校验全 true，输出区域清单（JSON，含 SHA-256） |
| 8 内存映射器 | `SnapshotMemoryMapper` + `ElfSegmentMapper` | ✅ 真机地址布局（零重定位），区域回读逐字节一致，15267 个 PP 堆引用全部解析 |
| 9 Dart 对象解码器 | `dart/decode/TaggedValueDecoder` / `DartObjectDecoder` + `dart/object/*` + `dart/ClassIds` | ✅ 5802 个对象与真机 dump 的 Python 解析结果逐条一致 |

**验收标准「从 Unidbg 内存中读取真实 String、Array、Instance，并与真机 Dump 解析结果一致」——达成。**

## 测试明细（SnapshotRestoreTest 4/4 PASS，全量 12/12 PASS，连跑两遍稳定）

1. `testMappedBytesMatchSnapshot` — pp/dispatch/thr 三表回读逐字节一致（重叠段除外）+ 9200 个对象体逐字节一致
2. `testObjectPoolPointerClassification` — PP 16384 槽：Smi 1071 / 堆内已解析 15267 / **未解析 0** / 堆外 46（指向 libapp 模块）；15267 与 e26_meta 的 candidate_objects 精确吻合
3. `testDecodeMatchesDeviceReference` — 与 `scripts/u3_reference.py`（复用 E26 的解析逻辑）逐条对照：**3534 字符串（含文本内容）、400 数组（含 length）、98 闭包、1770 实例**，全部一致；6 个 fallback 窗口数组按 truncated 语义对照
4. `testInvalidObjectDetection` — 未 dump 地址 / 未对齐 / heap 外指针均被拒绝；Null 对象（cid 171）正确识别

## 关键技术决策与实证

### 1. 地址布局：真机地址原样映射（原始地址 == 模拟地址，零重定位）
- 与 E26 Unicorn 回放完全一致，PP/THR/dispatch/对象图/模块内指针全部保持有效
- libapp.so 不走 Unidbg DalvikVM loader（只能加载到 Unidbg 分配的基址，会造成两套地址冲突）；因其 **0 重定位、0 导入**（静态审计确认），由 `ElfSegmentMapper` 按 bias_app 映射 3 个 PT_LOAD 段即完整
- 遵守铁律：**未修改任何内存中的数值**；代码段无重复映射

### 2. 重叠语义 = E26 Python 语义
PP 表（0x7a00580080）位于 heap 跨度内。恢复顺序按 E26：并集一次映射 → 写 PP → dispatch → THR → 对象图（后写者生效）。校验对重叠段采用 `verifyNonOverlapped`。

### 3. class id 表来自 Dart 3.10.8 SDK 原文 + 真机数据交叉验证
- `dart/ClassIds.java`：cid 名称表取自 dart-lang/sdk tag 3.10.8 `runtime/vm/class_id.h`
- 交叉验证：cid 62 样本 +8 处 = double 100.0 ✅；cid 171 = Null 对象 ✅；94/95 = OneByte/TwoByteString ✅（与既有 sandbox/decode.py 一致）

### 4. Array 布局实证（未照搬 SDK 源码臆测）
398 个 Array 样本全部一致：`+0 tags(4)`、`+4 观察为逐对象递增 Smi（含义未定，如实记录）`、`+8 type_arguments(压缩指针)`、`+12 length(Smi32)`、`+16 起压缩指针元素`；null = Null 对象 0x7a00008080 的压缩值 0x8081。
Instance 未臆测字段语义，按 4 字节槽扫描输出（老实标注"槽值仅供参考"）。

## 踩坑记录（沉淀）

1. `backend.getPageSize()` 在 Emulator 未初始化阶段返回 0 → 对齐结果全被抹成 0；改用固定 0x1000
2. `Elf64_Phdr` 的 `p_paddr` 必须跳过（8B），否则 filesz/memsz 错位一档
3. `FileChannel.read` 单次调用不保证填满缓冲，必须循环 readFully
4. meta 里 `len_pp` 等字段是十六进制（`0x20000`），十进制解析直接崩
5. Java `HexFormat.fromHexDigits` 默认 32 位，地址解析须用 `Long.parseLong(..., 16)`

## 已知边界（带入 U4）

- 对象图只覆盖 PP 一跳引用（E26 limit 1），传递闭包按需扩展
- 6 个 size_tag=0 对象只 dump 了 0x100 字节，解码器以 truncated 如实标记
- `+4` 字段（逐对象递增 Smi）含义未定；Instance 字段语义未映射
- Double/Mint 等布局已识别 cid 但未展开专用解码类（按需添加）

## 交付物

- `faee-unidbg/src/main/java/com/faee/unidbg/snapshot/`（4 类）、`dart/`（8 类）、`loader/`（空占位）
- `faee-unidbg/src/test/java/com/faee/unidbg/test/SnapshotRestoreTest.java`（4 测试）
- `scripts/u2_inspect_elf.py`、`scripts/u3_reference.py`
- `unicorn_poc/u3_out/u3_reference.tsv`（5802 条参照）、`e26_regression.json`（7/7 PASS）
- `faee-unidbg/logs/u3_all_tests.log`、`u3_all_tests_2nd.log`

## 原有功能回归

- E26 Python 回放重跑：**PASS 7/7**（`unicorn_poc/u3_out/e26_regression.json`）
- U1/U2 测试全量重跑：12/12 PASS，零破坏

## 结论

**U3 验收通过。真机 Dump 已完整接入 Unidbg，真实 Dart 对象在模拟内存中恢复并与真机解析结果逐条一致。**

下一步：**U4 —— Dart AOT 函数独立执行**（项目最大技术关口）。步骤 10 函数描述系统 → 步骤 11 调用约定适配 → 步骤 12 函数调用器 → 步骤 13 运行时依赖 → 步骤 14 真机对照。已有利器：E26 已证明 PP getter / dispatch 命中在 Unicorn 里可跑真实机器码，Unidbg 侧现只差调用现场准备。
