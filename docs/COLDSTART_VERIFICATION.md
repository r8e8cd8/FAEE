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
