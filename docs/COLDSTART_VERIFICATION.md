# 冷启动决定性假设验证结果

> 2026-12-07，A 组"只验证最关键的"，全部实跑（非推测）。样本 LocalSend 3.11.5 / Dart 3.11.5。
> 测试：`Q3ThrReconstructTest` / `Q3BssCheckpointTest` / `Q3ThrMinimalTest`（未提交）。

## 背景：待验证的四个假设

1. snapshot data 能否还原 THR 的 `+0x60`/`+0x88` 两个堆对象
2. 4 张 BSS 表(x21/x22/x26/x27) 能否从 snapshot 推出
3. 函数对象 x0/x1 能否从 snapshot 静态定位
4. 端到端脱机 PoC

## 实测结论

### 假设 1 —— 部分证伪，且难度远低于预期

`Q3ThrReconstructTest`（`/tmp/faee_thrrecon2.log`）：

- **`+0x60` 指向的对象整块 256B 清零后，回放照样 OK、解码与基线逐字一致**。
  它只是 scratch 堆顶区，**根本不需要还原原始内容**。之前"写未映射会崩"只说明需要一块可写内存。
- `+0x88` 指向的对象整块清零才崩；逐 qword 消融定位唯一必需字段：
  ```
  q6@0x30 = 0x4d50003f1  ★唯一必需
  其余 31 个 qword 全部可清零而回放正常
  ```
  失败模式：`Read addr=0x10 pc=0x129ab090`（经 THR 间接解引用一个 Task 引用）。

### 假设 2 —— 通过，且不需要复刻 snapshot

`Q3BssCheckpointTest`（`/tmp/faee_bssckpt.log`）：

在三个 checkpoint 读 x21/x22/x26/x27/x28 指向的 BSS 表内容：

| checkpoint | x22 | x26 | x27 |
|---|---|---|---|
| C1 loadLibraries 后 | `4c768e12...` | `5cf08e12...` | `00a0ae12...` |
| C2 patchFlags 后 | 同 | 同 | 同 |
| C3 Dart_Initialize 后 | 同 | 同 | 同 |

**C1==C2==C3**。这些表由 `libflutter.so` 的 `R_AARCH64_RELATIVE` 重定位在 ELF 加载期填好
（`.rela.dyn` 有 32157 条），`Dart_Initialize` 完全不碰它们。**脱机时只要把 SO 加载进 Unicorn，表自然就位。**

### 关键补充 —— `+0x88.q6` 跨进程稳定

`Q3ThrMinimalTest`（`/tmp/faee_thrmin.log`）：

| q6 替代值 | 结果 | 解码与基线一致 |
|---|---|---|
| 原始 `0x4d50003f1` | OK | ✓ |
| slot88 自身 tagged | OK（不崩） | ✗ |
| 返回值 tagged | OK（不崩） | ✗ |
| `0x1` / `0` | 崩溃 | ✗ |

q6 必须是**合法且内容正确的对象引用**,不能随便给。但 `q6=0x4d50003f1` 在本轮与前轮
共 **4 个不同进程 / VM 实例**中完全一致(PlatformSend thr=0x12e0e000、heapBase=0x100000000 均固定),
可作为常量写入 profile,**不需要从 snapshot 动态解出**。

## 综合:脱机现场构造的拼图已落地

| 现场要素 | 来源 | 状态 |
|---|---|---|
| heapBase | 8GiB compressed-heap reserve（Q1） | ✓ 静态可得 |
| x21/x22/x26/x27 BSS 表 | ELF 加载期重定位 | ✓ 加载即有 |
| x3 = THR 指针 | libflutter.so 固定偏移 | ✓ 静态可得 |
| THR `+0x58` | = heapBase | ✓ |
| THR `+0x60` | scratch，整块清零即可 | ✓ 无需还原 |
| THR `+0x88` | 只需 q6 一个稳定常量 | ✓ 可固化 |
| x0/x1 函数对象 | `findClosureTagged` snapshot 扫描已实现 | ✓ 已有 |
| x2 参数数组 | Smi/String 从零构造已实现 | ✓ 已有 |

**原本以为要复刻整个 snapshot 加载器（假设 1），实测证明不必要。**

## 剩余唯一硬骨头

**端到端脱机 PoC**：不调 `Dart_Initialize`、不用活 VM 录现场，从静态信息构造整份现场
（寄存器 + 栈 + THR + 最小对象），回放 LocalSend `_parseEntry` 9/9 truth、0 fault、精确停在 ret。

这一步过了，才敢说"脱机框架成立"。在此之前，所有"已脱机"说法都不成立。

## 七、端到端 PoC：失败 —— 上文乐观结论被推翻

`Q3ColdBootPoCTest`（`/tmp/faee_poc7.log`）。设计：Phase1 在活 VM 录整份现场模板
（34 寄存器 / 栈 / THR / 两槽 / String 对象）；Phase2 全新 emulator 只 `loadLibraries` +
`patchFlags`，**不调 `Dart_Initialize`**，自建 8GiB reserve、写回模板、直接回放。

- base 完全一致（app=0x12e80000 / flt=0x12000000）。
- oracle self-replay：272 指令、0 fault、解码与真值一致 → 模板本身没问题。
- **cold replay 失败**：66 指令处 `Read addr=0x13d3cff0` 未映射。
  诊断：`0x13d3cff0` 在 compressed heap base（0x100000000）之下、libapp 映射区之上，
  是 `Dart_Initialize` 分配的运行期匿名页 `0x13cc0000..0x13d48000`（9×64K），
  内容重复对象头 `8180000001000000`，libapp.so 文件未命中（非 file-backed）。
- 补 DLRT 槽（flutterBase+profile 偏移，纯静态写）无效；补上这段运行期页后推进到
  96 指令，新 fault `Read addr=0x7`（空对象字段）。每补一个洞冒出下一个。

### 结论：四实验的乐观推断不成立

上文"只需 2 对象 + BSS 表 + 一个常量 q6 就能构造现场"的结论**在端到端冷启动下被推翻**。
原因：那四个消融实验都是在**完整初始化的 VM**里做的——其它 live heap 状态（isolate 元数据、
class 表、interned 对象等）本来就都在，消融只证明了"在这些状态都存在的前提下，这几个槽不能动"。
它不能推出"只构造这几个槽就够了"。

**冷启动缺的不是几个离散槽，而是整个 live heap 状态。** 要真正脱机，仍必须复刻
snapshot → live heap 的完整还原（SDK `image_snapshot.cc` 的 `ImageReader::Deserialize`），
即原假设 1 的硬骨头，绕不过去。

## 诚实边界（更新后）

- 端到端脱机 PoC **失败**。当前"脱机"仅指"录过现场的目标，回放时不调 Dart API"，
  且**仍依赖一次活 VM 初始化**来产生那份现场和 live heap。
- 只在 LocalSend 3.11.5 上验证；其它版本需按 `dart_thread_offsets.json` 重跑。
- `q6` 跨进程稳定是 4 样本观察，换 Dart 版本可能变。
- 下一步真问题：实现 snapshot → live heap 反序列化（不是补槽），这是唯一剩下的决定性工作。

## 八、A 的务实落地：live-heap 镜像冷启动（2026-12-07，PASS）

`Q3ColdBootPoCTest.heapImageColdBoot`。上一节结论"必须复刻 ImageReader::Deserialize"
过于悲观——复刻整个 Dart 反序列化器需要几百个 cluster + 引用图 + class table，正是
`POSITIONING.md` 明确不做的事（那是 Blutter/reFlutter 的活）。A 有一个不需要复刻 VM
加载器、但同样达成"回放阶段不调 Dart_Initialize"的落地形式：

**把活 VM 初始化后的 live heap 全量 dump 成静态镜像，cold 只铺镜像 + 恢复现场 + 直接回放。**

- Phase 1（一次）：Dart_Initialize → invoke `_parseEntry` → 两级扫描低 8GiB 地址空间
  （1MB 探测可读性 + 64KB 细分读），dump 全部非零块。实测 **841 个 64KB 块 / ~53 MB**，
  覆盖 compressed heap（0x100000000+）、libflutter BSS/THR（0x12e0e000）、
  libapp 运行期页（0x13cc0000–0x13dd0000）、栈（0xe4ff0000）。
- Phase 2（每次回放）：**不调 Dart_Initialize**。mmap 8GiB + 铺回非零块 + 补运行期页映射
  + 静态写 DLRT 槽 + 恢复寄存器现场 → 直接 replay。

实测结果（连跑多次稳定）：
- cold replay **0 fault**、精确停在自身 ret（`0x13533d30`）、返回对象内存与 oracle
  **逐字节一致（0/32 diff）**、严格解码 text == "mobile crash"（不是 -1/null 假阳性）。
- head 前 16 条 PC 与 oracle 完全一致（同一起点、同寄存器）。
- 加了 `DartVmRuntime.setHeapBaseOverride(long)`：脱机时静态喂 heapBase（0x100000000），
  不再依赖 Dart_Initialize 的 8GiB mmap 拦截。这是之前 cid=-1 假阳性的真正根因
  （不是执行错，是解码器 heapBase 取不到）。

### 必须说清的两点

1. **insns 2712 vs oracle 272**。cold 走的中后段路径比 oracle 长 10 倍，但起点 PC 一致、
   返回对象逐字节一致、解码正确。推测是 heap 状态微差导致某循环多迭代，语义结果等价。
   这不叫"逐指令一致"，不能宣称执行轨迹完全相同。
2. **镜像仍需一次活 VM 初始化来 dump**。这是"回放脱机"（执行阶段不用手机/不用 VM 初始化），
   不是"给 SO + 参数就跑"的纯静态脱机。要走到后者，需要把 live-heap 镜像固化成随 profile
   分发的资产文件，并验证同一镜像能驱动不同输入/不同函数（已由 Q3StringParamConstruct /
   Q3ArgRewrite 证明参数可换，但尚未在纯 cold 镜像上重测）。

**结论**：A 的决定性命题"执行链不依赖 Dart_Initialize"已闭环（严格断言 PASS）。
剩余是工程化——镜像静态资产化 + 跨输入/跨函数复用 + 跨版本验证，不再是可行性风险。

## 九、磁盘资产化（PASS）与跨函数复用（FAIL）—— 2026-12-07

### 9.1 磁盘资产化：`Q3HeapAssetColdBootTest` — PASS

- `dumpAsset()`：活 VM 初始化一次，两级扫描低 8GiB，把 live heap + `_parseEntry` AOT 现场
  序列化成 `target/faee-assets/localsend-parseEntry.heap.bin`（841 块 / 53MB，MAGIC=FAEEHAP1）。
  资产头写入 libapp.so / libflutter.so 的 SHA256，回放时核对，防止拿错 SO 悄悄给错结果。
- `replayFromAsset()`：全新 emulator 只读资产，**0 次 Dart_Initialize**，逐组改 String data+length，
  9/9 对齐真机 truth（category/breaking/text/scopes 四字段逐字段），0 fault。
- 实测：触发 dump = 52 秒；**纯只读资产回放 = 3 秒**。三项硬证据排除假脱机：
  日志无 dump 输出、资产时间戳未变、四字段逐字段对齐。
- 资产按仓库 `.gitignore` 原则不入库（可再生），放 `target/faee-assets/`。

**判定**：heap 镜像脱机（同一函数的多输入复用）已闭环。"研究好后不用手机"在回放阶段成立。

### 9.2 跨函数复用：`Q3CrossFunctionAssetTest` — FAIL（保留为证据，@Ignore）

实验设计：同一份 `_parseEntry` 的 heap 资产，只换 `max(10,2)` 的 frame 现场，
在全新 emulator 里不初始化 VM 直接回放。通过标准：0 fault、停在 max 的 ret、X0==Smi(10)。

实测数据：

| 对照 | 结果 |
|---|---|
| **A：活 VM 内 self-replay**（同一 max frame） | 141 条、停在 ret `0x13533d30`、X0=`0x100000014` 正确、0 fault |
| **B：冷启动 + _parseEntry 资产 + 同一 max frame** | 前 64 条与 A **逐条零差异**（PC/x26/x28/x21/sp 全同），但 64 条后分叉，34062 条后跑飞进 libflutter `0x12b6ad94`，`Task.isMainThread() task null` |

- base 全部对齐：heapBase `0x100000000`、thr `0x12e0e000`、appBase/flutterBase 均一致。
- x0 差异是正常的（不同函数闭包）：max x0=`0x137ae408`、parseEntry x0=`0x13a34be4`，
  两者都落在 libapp.so file-backed 段，loadLibraries 已映射，不是根因。
- 排除了 `interpretIrregexp` 参数差异（统一成 true 后结论不变）。
- head 只记录前 64 条，分叉点在第 64~141 条之间，未再深挖（见下方诚实边界）。

#### 9.2.1 分叉根因精确定位（`Q3CrossDivergenceDiagTest`，2026-12-07）

旧结论"前 64 条一致、64 条后分叉"来自 `replay()` 的 head 上限——**该上限恰好掩盖了分叉点**。
新增独立诊断 `Q3CrossDivergenceDiagTest`（不改主代码）：活 VM 与冷环境各回放同一 max frame，
逐条记录 **PC + 全部 34 个寄存器**，对比第一条分歧。实测结果：

| 项 | 值 |
|---|---|
| 第一条分叉 | **step#46**（不是 64！），两侧 PC 均为 `0x13533cb0`，完全相同 |
| 分叉产生处 | step#45 `ldr w3, [x2]` @ `0x13533cac`，x2=`0x101880198`，执行前两侧 x3 相同 |
| 差异寄存器 | 只有 x3：live=`0x01241a11`，cold=`0x28786966` |
| 放大指令 | step#46 `add x3, x3, x28, lsl #32`（x28<<32 = heapBase，compressed pointer 解引用）→ 对象地址彻底分叉 |
| 终止状态 | 冷环境 601 条仍未停在 ret，endPc=`0x12955e84`；0 fault（不是内存缺失，是读到"合法但错误"的数据） |

**内存探针（决定性证据）**——同一地址 `0x101880198` 两侧内容：

```
活 VM(max 上下文):  @0x101880198: 0x0000001401241a11   [class 0x5a21c, 一个 Smi 数组对象]
冷环境(_parseEntry资产): @0x101880198: 0x72646e6128786966 = "fix(andr"  
                     @0x1018801a0: "oid, ios"  @0x1018801a8: "): mobil"  @0x1018801b0: "e crash."
```

**根因**：`max` 的 frame 在活 VM 里 x2 指向一个堆内 Smi 数组对象（地址 `0x101880198`），
而 `_parseEntry` 的资产把同一地址铺成了它自己的输入字符串 `"fix(android, ios): mobile crash"` 的 data 区。
两份堆镜像是按各自函数执行时的对象分配布局生成的，**地址相同但内容语义完全不同，不可互换**。
这不是"缺几个运行期槽位"（那是 `coldBootProof` 的失败原因），而是**堆内容级冲突**：
compressed pointer 把 offset 加上 heapBase 后，指向的是错误的堆对象类型。

**判定（不包装）**：
- 端到端未通过，且现在有精确根因，**不是补槽/补映射能修的**。
- **架构结论**：一份 heap 资产只能服务生成它的那个函数（或多个共享完全同一堆布局的函数）。
  "一份 App 级 heap 资产 + 只换 frame 跑任意函数"**明确不成立**。
- **可行路径**：每个目标函数各 dump 一份自己的 heap 资产（逐函数成本，但已被
  `Q3HeapAssetColdBootTest` 证明单函数 9/9 可行）；若要真正 App 级通用，需在构造 frame 时
  **同时重建该函数依赖的堆对象图**（类型/对象布局配置化 + 静态对象构造），这是独立的大工程，未做。

### 诚实边界

- 只在 LocalSend 3.11.5 / `_parseEntry` 与 `max` 两个函数上验证；根因在这一个分叉点上证据充分，
  但不能外推"所有跨函数分叉都是同一原因"（未测其它函数对）。
- 分叉不是内存未映射（0 fault），而是读到合法但语义错误的堆数据；补映射/补槽无效。
- 未验证：换一个同样复杂的业务函数（而非叶子函数 max）是否表现不同。
- `Q3CrossFunctionAssetTest.crossFunctionReuse` 加 `@Ignore` 仅为不污染全量套件，
  **不代表通过**；失败证据完整保留在类注释与日志。`Q3CrossDivergenceDiagTest` 是诊断，
  断言只保证"活 VM 对照基线正确 + 分叉证据产出成功"，不宣称跨函数复用成功。

### 9.3 每函数专属资产：`Q3PerFunctionAssetTest` — PASS（务实路线成立）

9.2 的根因（堆内容级冲突）预言：若换成目标函数自己的 heap 镜像，冷回放应当成立。
本实验做对照验证——为 `max(10,2)` 单独 dump 一份 live-heap 资产（两级扫描，840 块），
在全新 emulator 里不调 `Dart_Initialize`、只铺这份专属资产 + 恢复 max frame 回放：

| 项 | 结果 |
|---|---|
| Phase1 max 专属资产 | heapBase=`0x100000000`、entry=`0x13533bf8`、ret=`0x13533d30`、840 块 |
| Phase2 冷回放 | **141 条、停在 ret `0x13533d30`、X0=`0x100000014`=Smi(10)、0 fault** |
| 对照 | 指令数 141 与活 VM self-replay **完全一致**（对比 `_parseEntry` 冷启动的 2712 vs 272 路径差，这里无路径差） |

**判定**：「一份 heap 资产只服务生成它的函数」得到正反双向证明
（错的资产 → 46 条处语义分叉跑飞；对的资产 → 141 条逐条干净停在 ret）。
**每函数 dump 一次即可脱机调用**这条务实路线成立：脱机调用 N 个函数 = 预先生成 N 份函数专属资产。

**仍未达成的终极目标**：这仍是"回放脱机"（每函数需一次活 VM 初始化 dump），
不是"给 SO + 函数地址 + 参数就跑"的纯静态脱机。后者需要静态重建每函数依赖的堆对象图，未做。

### 9.4 依赖内存分类消融：`Q3MinimalHeapAssetTest` — 诊断（定量）

为判断"每函数 53MB 资产"能否缩小、以及静态构造该构造什么，把 max 专属资产的 840 块（52.5MB）
按地址段分类后逐类移除回放（全量基线 141 条 PASS 作对照）：

| 类别 | 块数 | 移除后结果 | 必需性 |
|---|---|---|---|
| HEAP（compressed heap） | 353 / 22.1MB | FAIL @58 条（读 `0xf`） | **必需** |
| RUNTIME（`Dart_Initialize` 匿名页） | 44 / 2.8MB | FAIL @103 条（读 `0x13e00350`） | **必需** |
| FLUTTER（libflutter BSS/RW） | 427 / 26.7MB | **PASS**（141 条全对） | **可省** |
| THR（Thread 区） | 16 / 1.0MB | FAIL @80 条（读 `0x1241a20`） | **必需** |
| STACK | 0 | — | 资产里本就无块（dump 栈为全零，回放用录制现场重建） |

**结论**：资产的**一半（FLUTTER 26.7MB）是冗余的**——它在 `loadLibraries()` 时由 ELF 重定位
（`.rela.dyn` 32157 条）免费填好，与 Q3BssCheckpointTest 的结论一致。
真正必需 = HEAP + RUNTIME + THR ≈ 413 块 / 26MB。
二次消融（对 HEAP 按 1MB 组逐组移除）：HEAP 353 块分 25 个 1MB 组，**只有 2 组必需**
（`0x100000000` 10 块、`0x101800000` 4 块；移除分别导致 58 条 fault / 190 条跑偏），
其余 23 组（≈339 块/21MB）移除后仍 PASS。

**终验最小集**：HEAP(14) + RUNTIME(44) + THR(16) = **74 块 / 4.63MB**，
冷回放 PASS（停在 ret `0x13533d30`、X0=Smi(10)、0 fault）。
相对 52.5MB 全量资产**缩小 11 倍**。证明：函数依赖的是**局部对象图 + 少量运行期页**，
不是整个堆——这是"静态构造对象图"路线的关键可行性依据。

**诚实边界**：
- 终验 insns=139 vs 全量 141（差 2 条），结果对象正确、0 fault、停 ret，但**非逐指令等价**。
- 这是 max（叶子函数、Smi 参数）的局部性，不能外推复杂业务函数；复杂函数依赖的堆块可能多得多。
- "可省的 FLUTTER 26.7MB"针对本样本冷启动路径（loadLibraries ELF 重定位填好），换版本/换 SO 需重测。
- 74 块仍需一次活 VM dump 才能知道内容；未实现从 SO/snapshot 静态生成这些块。

### 9.5 复杂业务函数对照：`Q3BusinessMinimalAssetTest` — 诊断（局部性不成立）

对 `_parseEntry`（复杂业务函数）复用 53MB 资产做同样的分类消融，
**严格解码对齐 truth**（不只是 0 fault + 停 ret）。基线 31 字符输入，解码 text=`mobile crash` 通过：

| 类别 | 块数 | 移除后 |
|---|---|---|
| HEAP | 353 / 22.1MB | FAIL @96 条 |
| RUNTIME | 45 / 2.8MB | FAIL @81 条 |
| FLUTTER（BSS） | 427 / 26.7MB | **FAIL @284 条** |
| THR | 16 / 1.0MB | FAIL @81 条 |

**结论（重要诚实边界）**：复杂业务函数四类内存**全部必需**，包括 max 里"可省"的 FLUTTER BSS——
因为 `_parseEntry` 走更深的 Dart 路径（正则/更多对象构造），依赖 BSS 表里的运行期状态。
**9.4 的"缩 11 倍"只适用于叶子函数，不能外推到复杂业务函数。**
"每函数小资产"路线对真实业务不成立，复杂函数仍需接近全量 53MB 资产。

**指令数差异已归因**：本次全量基线 `insns=8809`，A 阶段 `heapImageColdBoot` 是 `2712`，
更早 oracle 272——差异来自**输入字符串长度不同**：
A 阶段 `needleStr = INPUT = "mobile crash"`（11 字符），
磁盘资产与本次消融用 truth 最长输入 `"fix(android, ios): mobile crash"`（31 字符）。
输入越长，解析/正则循环迭代越多，指令数越大；三者口径不同，非数据矛盾。

**总判定（纯静态脱机距离）**：
- 叶子函数：依赖极小（74 块），但需 dump。
- 复杂业务函数：依赖近全量内存，且需 dump。
- 两者共同点：**仍需一次活 VM dump**，离"给 SO+参数就跑"的纯静态脱机都还差
  "静态生成这些内存块内容"这一步，且复杂函数要生成的块多得多。

---

## 十、攻"静态生成内存块"：资产解剖 + App 级基线验证（2026-12-07）

目标：不跑 `Dart_Initialize`，从 SO 静态构造出回放所需内存块。为定攻法，先解剖资产来源。

### 10.1 资产解剖：没有"搬字节"捷径（`tools/analyze_asset_static*.py`）

对 841 块 / 52.6MB 的 `_parseEntry` 资产逐块做来源匹配：

| 类别 | 块数 | 内容来自 SO snapshot? | 判定 |
|---|---|---|---|
| FLUTTER | 427 / 26.7MB | 27.2% "命中"是**全零假阳性**（命中偏移 `0xaf093` 全是 0，全零窗口在 snapshot 出现 2414 次） | 无法直接搬 |
| HEAP | 353 / 22.1MB | 248 块(70%)窗口 0% 匹配；最大块首 32 字节在 iso snapshot 全文精确出现 **0 次**；全 SO 搜索 352 个高熵块仅 15 个(4.3%)首 24 字节命中，且都在 ISO data 序列化流区 | **96% 是 Deserializer 产物** |
| THR | 16 / 1.0MB | 93.8% "匹配"是 tagged Smi 假象 | 含运行期 task 指针 |

对象头里带绝对指针（如 `0x100000000` 块内 `0x12e18680` = appBase 附近），
静态生成必须做指针修正。snapshot header 实测：`magic=f5f5dcdc` + LEB128 长度 + hash + 编译选项串，
ISO data 长度 `0x5a4819`（5.9MB），标准 Dart 序列化流。

**结论**：HEAP 不能从 SO 直接搬字节，需复刻 Dart Deserializer（`image_snapshot.cc` 语义）。

### 10.2 App 级"干净 heap 基线"：确定性 + 通用性（`Q3StaticHeapBaselineTest`）

新断点：`callDartInitialize` + `prepareIsolate` 之后、**不调用任何业务函数** dump heap。
两次独立 emulator 各 dump 一份 + 与函数资产比对：

| 比对 | 块数 | 结果 |
|---|---|---|
| 基线 run1 vs run2（确定性） | 840 vs 840 | **833 块逐字节相同**，仅 7 块不同（185 字节） |
| 基线 run1 vs parseEntry 资产（函数增量） | 840 vs 841 | **813 块完全相同**，仅 27 块不同（10520 字节） |

**这是决定性发现**：53MB 资产里 **97% 是与函数无关的 App 级基线**，且跨 emulator 确定性一致。
静态生成目标可从"每函数 53MB"降为"一次 App 基线 + 每函数约 10KB 增量"。

### 10.3 差异块定位（`Q3BaselineDiffLocateTest`）

- **7 块非确定字节**：THR/RUNTIME 块内 `8b 13 82 a9 68 eb 05` 类指针两次不同（运行期栈/地址痕迹），
  FLUTTER 1 块 3 字节、e4ff0000 1 字节。**HEAP 初始对象图 0 块变化——完全确定**。
- **27 块函数增量**：绝大多数仅 1~5 字节；4 块较大：`0x12da0000`(FLUTTER,3341B)、
  `0xe4ff0000`(RUNTIME,5602B)、`0x101880000`(HEAP,782B) 是输入字符串数据/参数对象，
  `0x13f40000` 是资产多出的一块（基线里全零被跳过）。

### 10.4 仍在验证的关键分叉：`Q3PreInitMemoryTest`

840 块里有多少在 `loadLibraries()` 之后、`Dart_Initialize()` **之前**就已存在？
- 若大部分块在 pre-init 已确定性存在 → 静态生成 = **ELF 加载 + 静态重定位**（框架已具备），不需 Deserializer。
- 若 HEAP 块全是 init 后才有 → 才必须复刻 Deserializer。
结果待补。所有相关测试/脚本均未提交，HEAD 仍 `0c042ea`。

### 10.5 pre-init 内存覆盖：静态可生成性定量（`Q3PreInitMemoryTest`）

在 `loadLibraries` 之后、`Dart_Initialize` **之前** dump（A），与 init+isolate 后基线（B）比对：

| 类 | A 阶段已存在且与 B 逐字节相同 | B 新增（需 Dart_Initialize） |
|---|---|---|
| FLUTTER | 421 块 / 26.3MB | 1 块 |
| RUNTIME | 11 块 / 0.7MB | 32 块 / 2.0MB |
| THR | 8 块 / 0.5MB | 2 块 |
| HEAP | **0** | **353 块 / 22.1MB（全部）** |
| 合计 | **440 块 / 27.5MB（纯静态可生成）** | **388 块 / 24.3MB** |

**结论**：基线 52% 可由纯 ELF 加载 + `patchDlrtSlotsStatic` 静态生成（框架已具备）；
剩余需 init 的部分里，**HEAP 353 块 22.1MB 是唯一硬骨头**。

### 10.6 静态拼图回放 PASS（`Q3StaticComposeTest`）—— 决定性验证

用三层内存底构造 replay 环境，**全程不调 Dart_Initialize**：
1. `loadLibraries` + `patchDlrtSlotsStatic`（纯静态）
2. HEAP 353 块 —— 从干净基线取（**模拟未来 Deserializer 的产出**）
3. 资产的非 HEAP 块 + 27 块函数增量（模拟未来参数构造）

**结果：9/9 输入全部对齐 truth**（category / breaking / text 逐字段一致），
指令数 2712~8809 与全量资产回放一致。

**判定（不包装）**：这证明"静态生成链路"的模型成立——
只要 **HEAP 22.1MB 能被静态生成**，整个给 SO + 参数就跑的纯脱机链即通。
本测试用 dump 基线"扮演"未来的 Deserializer 产出，**不是**已经实现静态生成；
它精确锁定攻坚面为"HEAP 对象图反序列化"这一个点。

### 10.7 HEAP 反序列化的真实工程量（诚实评估）

- HEAP 对象结构实测： cid=8(Field) 31003、cid=94(OneByteString) 2769、cid=7(Function) 3717 等；
  对象头 `72 e2 05 00 ...`，对象紧密连续排列，字符串内容可读（`null`/`Library`/`dart:core`）。
- 字符串在 iso snapshot data 里能找到但**位置分散**且部分找不到（`_initAot` 无命中），
  证明是"解压/重排"而非原样搬运，必须做真正的 cluster 反序列化。
- **行业现实（Web 调研）**：实现 snapshot 解析器约需**两周**、**31+ cluster 类型**；
  现成工具（darter / Doldrums / JEB 插件）**只支持 Dart 2.10~2.17**，
  本项目 snapshot hash `78da37fed6...`（LocalSend 3.11.5）不在支持列表，**无法复用**。
  Dart 序列化格式随版本变化 → 逐版本复刻与"每个 App 通用"目标存在结构性矛盾。
- 仓库已有 `snapshot/` 包（SnapshotReader/MemoryMapper/Manifest/Validator）只读现成 dump，
  **不做从 SO 反序列化**，其"真机绝对地址零重定位 + PP/dispatch/THR 重叠"经验可复用。

**两条待评估路径**：(a) 逐 cluster 复刻 Deserializer（通用但重，逐版本）；
(b) 数据驱动重建（snapshot 对象模板 + 指针批量修正，轻但绑定版本）。

### 10.8 cluster 解析初探：格式未攻克（诚实记录）

尝试解析 ISO snapshot data 的 cluster 目录以评估工程量：
- header 实测布局：`magic(4)=0xdcdcf5f5` + `length(4 LE)=0x5a4819` + 8 字节标志 +
  `hash(32 ASCII @偏移0x14)="78da37fed6bf1489361a312568249f3f"` + features 字符串（以 0x00 结束 @0xc4）。
- cluster 数据从 0xc5 开始，但用简单 ULEB128 解析 (tag,count) 得到垃圾值
  （count 达 10^40 量级）——Dart 的 `WriteStream`/`clustered_snapshot` 格式并非裸 ULEB，
  直接格式猜测失败。
- **未攻克**：本轮未实现 cluster 反序列化。按行业经验这是 31+ cluster 类型、约两周的工程，
  且绑定 Dart 版本。此项作为明确的未完成硬骨头留给后续。

### 10.9 静态可取得硬上界：HEAP 只有 0.4%（决定性，封死搬字节路线）

`tools/coverage_upperbound.py`：把 HEAP 353 块切成 32 字节窗口，剔除低熵（全零/单字节重复，
可由规则生成），剩余 694639 个高熵窗口（21.2MB）去 libapp.so + libflutter.so 全文做精确匹配：

- 能精确找到的：**2615 个窗口 / 0.1MB = 0.4%**
- **硬上界：从 SO 静态取得最多覆盖 HEAP 高熵内容的 0.4%，99.6% 必须靠 Deserializer 重建。**

命中样例全是 Dart 常量字符串（`No api calls are allowed`、`_Translations$deviceData` 等），
来自序列化流里的原始字节；其余对象头/指针/字段布局都是反序列化计算产物。

**这是纯静态脱机的数学边界**：
- 已证伪：从 SO 搬字节生成 HEAP（上限 0.4%）。
- 唯一出路：完整复刻 Dart Deserializer（31+ cluster、~2 周工程、绑定 Dart 版本；
  现成工具 darter/Doldrums/JEB 只支持 Dart 2.10~2.17，本项目 hash `78da37fe` 不支持）。
- 与"每 App 通用"存在结构性矛盾：Dart 序列化格式逐版本变化，逐版本复刻不可持续。

**务实结论**：纯静态脱机（给 SO+参数就跑）在通用框架层面**当前不可行**。
可达的最佳现实形态是"每 App 一次基线 dump（97% 可复用）+ 每函数增量 ≈10KB"，
即 App 级一次现场采集，之后永久脱机——这是回放脱机，不是纯静态。

---

## 十一、决定性认知纠正：通用脱机早已成立，10.9 的"不可行"是伪命题（2026-12-07）

### 11.1  TARGET 定义错误：把"不调 Dart_Initialize"当成了脱机目标

复盘发现项目长期存在一个概念混淆：**把"不调用 Dart_Initialize"等同于"脱机"**。
这是错的。`DartVmRuntime.callDartInitialize()`（`DartVmRuntime.java:325`）的实现是
`flutterModule.callFunction(emu, offset, params)`（第 397 行）——
即**在 Unicorn 里执行 libflutter.so 自带的 `Dart_Initialize` 机器码**。
它内部会执行 SO 里现成的 Deserializer，把 ISO snapshot 反序列化成完整 HEAP。
这不是真机、不是活 VM、不是 dump——它是**纯软件静态执行的 SO 机器码**。

因此第十节攻的"静态生成 HEAP / 复刻 Deserializer"是一个**伪需求**：
Deserializer 根本不需要用 Java 复刻，libflutter.so 里就有，Unicorn 直接跑即可。
10.9 的"0.4% 硬上界 → 纯静态不可行"结论，**只封死了"从 SO 搬字节生成 HEAP"这一条
我们自己虚构的路线**，与"通用脱机"这个真实目标无关。

### 11.2 决定性证据：U11 纯 SO 直调，零真机零资产（`U11ArgInvokeTest`，4/4 PASS）

实测（2026-12-07，`mvn -o test -Dtest=U11ArgInvokeTest`，210 秒，BUILD SUCCESS）：

```
callDartInitialize: passed=true  svc=52  largeMmapIntercept=1  mapped=0x100000000
_parseEntry(feat: add dark mode) = ChangelogEntry{category=0,scopes=0,breaking=0,text=add dark mode}
TRUTH-FEAT PASS
max(3,7)=7   max(10,2)=10        （参数敏感，随实参变化）
_parseEntry 9 组真机 truth 矩阵：cat/scopes/breaking/text 逐字段全对 → PARSE-TRUTH MATRIX 9/9
Tests run: 4, Failures: 0, Errors: 0, Skipped: 0
```

**运行时依赖只有三样**：`vm.json` profile + `libflutter.so` + `libapp.so`。
无真机、无 dump、无 heap 资产、无 record 现场——`invokeClosureWithArgs` 每次自带
`prepareIsolate`（幂等）+ `Dart_EnterScope/ExitScope`，直接走 Dart API 构造参数并调用。

### 11.3 profile 也纯静态：`profile-build` 从 APK 推导，零设备

`flutter-aot-inspector/runtime/profile_builder.py:141`：
`build_profile(apk, profile_id, ...)` 内部 `extract_apk(apk, work_dir)` 提取 SO +
从官方符号表 / ELF / `faee_probe_config.h` 同源推导全部偏移（`vm_api_offsets` /
`snapshot_symbols` / `flags` / `dlrt_slots` 等）。无 adb / device / frida / subprocess 依赖。
vm.json 的 `description` 字段自证："全部字段由 gen_probe_config.py 从官方符号表/ELF 推导"。

### 11.4 最终结论（纠正 10.9，不包装）

**真正的"通用脱机框架"（不用手机，给 APK 即可分析执行）在组件层面已经全部具备**：

| 环节 | 能力 | 证据 |
|---|---|---|
| APK → profile | 纯静态推导 | `profile_builder.build_profile(apk,...)` 零设备依赖 |
| profile + SO → VM | Unicorn 内跑 SO 自带 Deserializer | `callDartInitialize` passed=true |
| VM + 参数 → 函数结果 | Dart API 直调闭包 | `_parseEntry` 9/9 truth、`max` 参数敏感 |
| 函数 → 语义解码 | 字段逐字段对齐真机 | ChangelogEntry 四字段全对 |

**这不是"回放脱机"**——没有录现场、没有 dump 堆、没有资产文件。每次都是全新 emulator
从 SO 初始化 VM，然后调用任意函数。这就是 Unidbg 式的通用脱机执行。

**仍需诚实标注的边界**（不等于不可行，是工程量问题）：
- 只在 LocalSend 一个 App 上验证端到端；`profile-build` 对新 App 的偏移推导成功率
  未做批量回归（README 提到第二个 App BilldDesk 已解析 172 对象，但非本脱机链）。
- Dart 版本绑定仍在：换 Flutter 版本需重新 `profile-build`（自动、静态，但需重跑）。
- U11 直调走 Dart API，比 AOT 现场回放慢（210 秒/4 测试）；追求速度才需要 record/replay，
  但那属于"回放脱机"优化，不是脱机可行性问题。

**一句话**：项目从一开始就想通了脱机，只是自己设了个"不调 Dart_Initialize"的伪目标，
绕去攻"静态生成 HEAP"这个不存在的需求。10.9 的结论作废，以本节为准。

---

## 十二、通用性端到端验证：4 App / 4 Dart 版本（2026-12-07）

第十一节证明"脱机可行"，本节验证"每个 App 都能用"的真实覆盖与边界。

### 12.1 profile 覆盖：4 个 App，4 个 Dart 版本，全部纯静态推导

| App | Dart 版本 | paramsVersion | API 偏移 | SHA 绑定 | profile 纯静态 |
|---|---|---|---|---|---|
| LocalSend 3.11.5 | 3.11.5 | 9 | 32 | 是 | 是 |
| eBay Motors | 3.6.2 | 8 | 32 | 是 | 是 |
| billd | 3.x | 9 | 32 | 是 | 是 |
| 闲鱼 idlefish | 2.19.6 | 7 | 32 | 是 | 是（但符号源错配，见 12.3） |

### 12.2 跨版本纯脱机端到端 PASS（实测）

- **`U11ArgInvokeTest`**（LocalSend 3.11.5）：4/4 PASS，210 秒。
  `_parseEntry` 9 组真机 truth 逐字段全对，`max` 参数敏感。纯 Unicorn 零资产。
- **`U11CrossVersionRuntimeTest`**（eBay Motors 3.6.2）：1/1 PASS，92 秒。
  关卡 A 通过（8GiB mmap 拦截真实发生），`_newEmpty` cid/ToString/返回对象 0x20 字节
  与真机 oracle 逐字节一致，`max(3,7)=7`/`max(10,2)=10`。
  **这是与 LocalSend 不同 Dart 大版本的端到端证据——通用性跨版本成立。**
- **`Q3CrossVersionDirectTest`**（billd 3.x）：关卡 A PASS + AOT 现场回放 `identityHashCode`
  对齐（走 record/replay，非纯直调；作为第三个 App 的初始化能力佐证）。

### 12.3 通用性的真实边界：闲鱼符号错配（如实，未通过）

`U11IdlefishRuntimeTest`（闲鱼 Dart 2.19.6）**如实断言关卡 A 失败，不包装**：
- profile 的 SHA 绑定 APK 内 stripped SO（`4c86fb...`）；
- 但偏移来自官方 symbols.zip 的 symbolized SO（`980382...`，153MB）；
- 两者**不是同一构建**，`verifyInitFingerprint()` 必然不符，跳到别的函数，svc=0，关卡 A 失败。

这是 `profile_builder` 的**符号源约束**：它按引擎版本下载官方 symbols.zip 定位偏移
（`profile_builder.py:205-215`），当官方符号表与 APK 内 SO 同源时全链通（eBay/billd/LocalSend），
错配时（闲鱼 2.19.6）不可用。**这是 profile-build 阶段的构建匹配问题，不是脱机框架缺陷**；
修复方向是为错配版本提供"从 APK 内 SO 直接定位偏移"的备选路径（尚未实现）。

### 12.4 判定（不包装）

- **通用脱机成立**：3 个不同 Dart 版本（2.19.6 除外）的 App 均可纯 Unicorn 初始化 + 函数调用，
  结果对齐真机；profile 全链纯静态（APK→profile→VM→函数）。
- **边界**：Dart 2.19.6（闲鱼）因官方符号表与 APK SO 错配，当前 profile-build 产出的偏移不可用，
  关卡 A 失败。这是符号源构建匹配问题，可修（备选定位路径），未修。
- **未做**：未在 >4 个 App 上批量回归 profile-build 成功率；billd 走 AOT 现场回放非纯直调。

---

## 十三、闲鱼符号错配修复尝试：部分成功，未修复（2026-12-07，诚实记录）

针对 12.3 的闲鱼阻塞，尝试用"机器码指纹平移 profile 偏移"自动修复：
（`tools/verify_idlefish_shift.py`、`Q3IdlefishShiftFixTest`）

### 13.1 部分成功：代码段可重定位
- `Dart_Initialize` 机器码指纹（前 16 字节）在 APK stripped SO 里**唯一定位**到 vaddr `0x81dea8`，
  profile 原值 `0x818a90`，delta = **+0x5418**。
- 另外两个能唯一定位的 API（`Dart_RootLibrary`、`Dart_NewBoolean`）delta **也是 0x5418**，
  强烈支持代码段统一平移。
- 只平移代码段 API 偏移 + 更新真实指纹后，**指纹校验 PASS**，`Dart_Initialize` 真正被调用
  （有错误串返回，不再是跳飞、svc=0）。证明重定位让执行流进了正确的函数。

### 13.2 未完成：bss/flags 布局不同，不能用统一平移
- 关卡 A 仍失败：`VM initialization failed - VM Flags not initialized.`
- 反汇编对比两边 `Dart_Initialize` 引用的 .bss 地址集合：
  - symbolized SO：`0x99c4a4`/`0x9988e8`/`0x99e408`...
  - stripped SO：`0x99e460`/`0x9a2024`/`0x99dcd0`...
  - **交集为空**——两个构建的代码结构本身不同，不是同一产物平移。
- 因此 flags（`initialized_`/`precompiled_mode`）、support_offsets、snapshot 符号都需**逐一重定位**，
  不能套用代码段的 +0x5418。

### 13.3 判定（不包装）
- 闲鱼（Dart 2.19.6）**仍未修复**，关卡 A 未通过。
- 已证明：代码段 API 可用机器码指纹自动重定位（通用能力，有实用价值）。
- 未完成：bss/data 段符号的自动重定位（需逐符号特征提取，独立工作）。
- 这是 profile-build 的符号构建匹配问题，不是脱机框架缺陷；修复优先级低于已通的 3 个版本。

### 13.4 根因钉死（2026-12-07 18:15，精确地址对）
工具：`faee-unidbg/tools/analyze_idlefish_bss.py` + `llvm-objdump` 两边反汇编对照。

**决定性证据：同一个 `Dart_Initialize` 函数入口处第一条 BSS 访问指令不同：**

```
symbolized SO @0x818aa8:  adrp x19, 0x99c000 ; add x19, x19, #0x4a4
                          -> Flags::initialized_ = 0x99c4a4
                          ldaxrb w9,[x19] / stlxrb / cbz -> 检查 params version==7 后原子置1
stripped    SO @0x81dec0: adrp x19, 0x9a2000 ; add x19, x19, #0x24
                          -> Flags::initialized_ = 0x9a2024
                          ldaxrb w9,[x19] / stlxrb / cbz  (完全相同的指令序列)
```
- 两个 SO 里 `Dart_Initialize` 入口**机器码语义相同但 BSS 立即数不同**：
  官方 `0x99c4a4`，APK 真实 `0x9a2024`，delta = **+0x5d80**。
- 而 profile(`idlefish-arm64.vm.json`) 里记的 `flags.initialized_ = 0x99c4b0`，
  **连官方 SO 的符号真值 `0x99c4a4` 都对不上**（差 0xc，semantic 串位到 FLAG_print_flags 一侧），
  说明 profile 的 flags 取值本身还有一轮记错，不只是构建错配。
- `patchFlags()` 写的是 `flutterBase + 0x99c4b0`，对 APK SO 而言是无关 BSS 单元；
  真正的 `0x9a2024` 保持 0 -> Dart 自查报 `VM Flags not initialized`。

**段布局对照（tools/analyze_idlefish_bss.py 实测）：**
```
PT_LOAD delta: 0x2180 / 0x5840 / 0x5b78（逐段不同）
Dart_Initialize 代码 delta: 0x5418
错误串 "VM Flags not initialized" vaddr delta: 0xdb4
initialized_ BSS delta: 0x5d80
```
-> **不存在任何统一平移量能同时修复代码段与数据段**；13.1 的 API 重定位只解决了执行流进对函数，
   数据符号必须逐个按"引用它的机器码 adrp/add 立即数"重定位（或在 stripped SO 上做符号恢复）。

**结论：** 闲鱼这一例的"symbols.zip 与 APK SO 不同构建"不是抽象说法，已落到具体地址对：
官方 `initialized_=0x99c4a4` -> APK `initialized_=0x9a2024`（+0x5d80），profile 还错记成 `0x99c4b0`。
修复路径明确但属 profile-build 增强：对 stripped SO 做 API 指纹定位 + 逐数据符号 adrp/add 特征提取。

### 13.5 一句话定性（用户确认，作为全项目口径）
> **就差闲鱼这一个 App 的打包方用了定制 SO，需要给它单独做"从 stripped SO 反推符号"的活。
> 这是 profile-build 的增强，不是脱机框架的洞。**

即：框架、官方符号包、指纹校验三者都正常；闲鱼是唯一反例，问题是它打包的 `libflutter.so`
与官方同版本产物非同一构建。修复属于 profile-build 能力扩展（stripped SO 符号恢复 / 逐符号
adrp+add 特征提取），不改变执行框架，也不影响已通过的三个 Dart 版本。

---

## 14. 符号包可下载性的通用判定规律（2026-12-07 18:35，跨样本实测归纳）

### 14.1 URL 模板与唯一变量
官方符号包 URL 固定模板，只有 `{engine_rev}` 是变量：
```
https://storage.googleapis.com/flutter_infra_release/flutter/{engine_rev}/android-{abi}-release/symbols.zip
```
代码位置：`flutter-aot-inspector/runtime/engine_probe.py` 的 `SYMBOLS_URL`。

### 14.2 三层通用判定（对任意 App）
| 层 | 判据 | 通过 | 失败样本 |
|---|---|---|---|
| 1 | libflutter.so 内是否写有真 engine commit（40-hex） | 进入第 2 层 | **WeAppDev 2.16.1**：3 个 40-hex 全是噪音（BoringSSL cipher / LLVM toolchain commit），SO 内无真 commit |
| 2 | 对每个候选发 GCS HEAD，返回 200 的才是真 commit | 得到符号包 URL | 候选全 404 → profile-build fail-closed |
| 3 | 官方符号 SO 与 APK 内 SO 是否同一构建 | 偏移可直接用（eBay/billd/MyBMW/BiliTune/olib） | **闲鱼 2.19.6**：符号包是官方的，但 APK SO 是定制构建 → 偏移错配 |

第 2 层 HEAD 验证是**唯一通用判据**，实现对任意 Dart 版本有效（`engine_probe.py:verify_revision`）。

### 14.3 已证伪的错误路线（不要再试）
**官方发布清单 `releases_linux.json` 的 `hash` 字段 ≠ engine commit**。实测：
- 各 Dart 版本（2.16/2.19/3.6/3.9/3.11…）的清单 hash 对 `android-arm64-release/symbols.zip` **全部 404**；
- SO 内可下载的真 commit（eBay `82bd5b7…` / billd `587c18f8…` / 闲鱼 `1a65d40…`）**一个都不在**发布清单里。
- 两者不同层：清单 hash 是 Flutter **framework** commit，符号包按 **engine** commit 存储。
→ "按 Dart 版本从发布清单反查符号包"路线已否掉。

### 14.4 闲鱼 vs WeAppDev 性质不同
- **闲鱼**：`engine_probe.py --verify` 也判 failed（SO 内 3 候选全 404），但实际使用的 `1a65d40…`（HEAD 200）
  来自早期人工符号源。问题在**第 3 层**（官方符号 SO ≠ APK 定制 SO），属"从 stripped SO 反推符号"增强。
- **WeAppDev**：SO 内**根本没有** engine commit（3 个 hash 全是内部噪音），卡在**第 1 层**，
  连符号包都定位不到。这是 profile-build 的可探测性边界，fail-closed 是对的。

### 14.5 5 个新样本自动探测复验
`engine_probe.py --verify` 对 MyBMW(3.9.2) / BiliTune(3.12.2) / olib(3.12.0) / BilldDesk(3.10.8)
全部 `verified`，各自 SO 内有真 commit 且 HEAD 200（d2913632 / a10d8ac3 / 4c525dac / 587c18f8），
profile-build 可正常推进，不重蹈 WeAppDev。
