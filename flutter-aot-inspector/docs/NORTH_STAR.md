# 北极星目标：Flutter 专用 Unidbg

> **一句话目标**：能够加载 `libapp.so`，恢复必要 Dart 运行环境，独立调用真实 Dart AOT 函数，并提供可控的动态调试能力。

本文是 `flutter-aot-inspector` 主工具链与 `unicorn_poc/` 验证工作**共同的验收口径**。E16–E22 的全部 Unicorn 实验都指向这个落点，而不是各自独立的技巧演示。

**任务分解与推进顺序见 [`ROADMAP.md`](ROADMAP.md)**：8 个阶段、58 项任务、三个验收节点（M1/M2/M3）与 P0–P4 优先级；当前从 P0"选定真实目标函数"开始。

## 第一阶段刻意收窄的范围

- **不支持整个 Dart VM**：不做完整 isolate 调度、GC、全量内置库；只恢复目标函数执行所必需的那部分运行时状态。
- **不支持所有 Flutter App**：只盯一个真实 App（BilldDesk v0.659.0）的一个真实业务函数。
- **不以覆盖多版本为目标**：版本与 ABI 适配是收敛达成之后的事，不是第一阶段的成功标准。

## 第一阶段的验收定义

做到以下两条，即算达成第一阶段目标：

1. **脱离原 App 完整启动流程**：一个真实 App 的一个真实业务函数成功执行——不需要原 App 自己走到那个函数，由我们在沙箱里主动调用。
2. **可控的动态调试**：执行过程中能下断点、查看内部状态。当前可落地的是机器码层（ARM64 寄存器、内存）；能否映射到 Dart 源码级变量另行界定，**不混入第一阶段的验收线**。

## 当前位置（2026-12-03）

### 已验证的地基

| 实验 | 结论 | 对应目标环节 |
|---|---|---|
| E16 / E17 | `libapp.so` 完整映射进 Unicorn，12,467 个入口枚举 | 加载 `libapp.so` |
| E18 + 真机对照 | 叶子函数独立执行；逐值对照 29/29 | 独立调用真实 AOT 函数（纯寄存器子集） |
| E19 / E20 | tagged 堆、THR、PP getter 56/56、dispatch 6/6 | 恢复运行时状态的最小子集 |
| E21 / E22 | 真机 dump → 离线 decode → Unicorn 重放，3/3 | 对象快照进入沙箱 |
| E23 | 带调用链的真实函数端到端执行 + 6 个断点快照，7/7 | 端到端机制 + 断点调试首通 |
| **E24** | **App 私有业务函数 `ddg` 真实语义端到端，18/18 与真机逐值一致** | **M1：独立执行真实业务函数 + 语义正确** |
| **E25** | **真机 PP/dispatch/THR 整块快照同地址重放，9/9（PP getter 4/4、dispatch 3/3、字节一致 3/3）** | **真实运行时表进入沙箱，不再依赖手工表** |
| **E26** | **PP 直接引用的 9200 个堆对象按真机地址回写，7/7；4 个 PP getter 返回值全部解析到真实对象体** | **PP 槽从裸地址升级为可解析对象引用** |
| **E30** | **真机 E25/E26 完整现场（THR 0x800/BFS 闭包 9224 对象/同地址 bias）原样搬进 Unicorn 驱动 ddg，18/18 与真机 truth 逐值一致** | **真机快照语义可用（不只是字节一致）** |
| P0 | `target_function.json`：真机绑定的 App 私有函数 `main@0x6ba69c` + 依赖清单 | 阶段 1 目标函数选定 |
| P1/P2/P3 | `fae_engine.py` 模块化；引擎自测 5/5、`main` wrapper 执行 7/7（body 为验证桩）、调试器 7/7 | 加载器/RuntimeContext/调用引擎/Debugger/ObjectViewer 首版 |
| P4（部分） | LocalSend `libapp.so` 3 个 PT_LOAD 逐字节一致、snapshot 符号可解析 | 跨 App 加载器适配（不含函数执行） |
| P7（部分） | 三组真机对象改参数重复调用 + save/restore 上下文，4/4 | 重复调用与环境适配（dispatch 为验证桩） |

### E23 的位置与边界（2026-12-03）

用真机确认入口的 `identityHashCode`（`0x23e0d8`）跑通了完整调用链：`stp 建帧 → bl 内层 → 对象 header 提取 cid → dispatch 查表 → blr → 两层 ret`，输入对象来自 E21 真机 dump，6 个断点处记录寄存器快照（含栈帧实参槽），返回值与验证桩一致，**7/7 通过**。这一步同时命中"端到端执行"和"断点查看内部状态"两个缺口。

但必须诚实标注，E23 **还不是**"App 私有业务函数的真实语义执行"：

- `identityHashCode` 是 core 函数，不是 App 私有业务函数；验证的是"带调用链的真实 AOT 函数能在沙箱里端到端跑"这一机制。
- dispatch 表项 `0x692e84`（`mov x0,#2; ret`）是选用的验证桩，不是 `identityHashCode` 对 cid=94 真实会调用的 hash 实现；返回值 2 证明调用链完整，不证明业务语义正确。
- 真实 dispatch 表内容依赖快照反序列化，尚未解决。

### P0–P3 的位置与边界（2026-12-03 21:13）

`target_function.json` 选定 `main`（lib=Rbi，真机绑定 `0x6ba69c`），静态依赖清单：wrapper 9 指令、body 803 指令 / 3,212 字节、38 个 PP 偏移、3 个 THR 偏移、58 个 libapp 内调用目标、1 处 dispatch 读表。`fae_engine.py` 已把加载器、RuntimeContext、Debugger、ObjectViewer 模块化；自测 5/5（三断点、单步、返回、x0=2、String 对象还原），`main` wrapper 执行 7/7（三断点、单步、无错误、返回值带回）。

边界：`main` body 被替换成 `mov x0,#2; ret` 验证桩，只验证包装层调用链，不验证业务语义；PP/dispatch 表仍由沙箱显式构造；设备离线，未与真机结果对照。调试器已补齐条件断点、逐指令 Trace、调用记录、改寄存器后继续、暂停/继续/重置（7/7），但仍是 ARM64 机器码级，不映射到 Dart 变量。LocalSend 只完成加载器适配，未执行函数。

### E24 —— M1 达成（2026-12-03 22:20，新设备 792884ac）

新设备（小米 nabu / Android 11）上线后完成真机取证 + 端到端闭环：

- **环境实证**：`e3` 冒烟全通（Dart_Initialize 指纹校验、CreateIsolateGroup、runnable、RootLibrary=Rbi），证明 profile 的 so 内部偏移跨设备通用（旧设备 API 36 → 新设备 API 30）。
- **e9closure**：529 实例 / 172 去重 / 0 SEGV，`main=fn003d1ac1` 与旧设备逐字一致；`ddg=fn00398381@0x3d66c8`（lib=pri，App 私有库）。
- **真机 truth**：`e9invoke ddg` 18 组逐值验证，发现真实语义是 ASCII 大写转小写（`ddg(65)=97`、`ddg(90)=122`、非字母不变）。
- **E24 端到端**：Unicorn 执行 `ddg` + inner `0x3d6710` 的**真实机器码**（非验证桩），18/18 与真机逐值一致，含断点快照记录内部寄存器。这是第一个"App 私有业务函数 + 真实语义 + 真机对照"三合一的 M1 里程碑，彻底超越 E23 的 core 函数 + 验证桩。

边界：`ddg` 是纯整数函数（Smi 编解码），不依赖 PP/dispatch/对象池；带复杂对象参数、依赖真实对象池的函数（如 `main` body 803 指令）仍未端到端执行。

### E25 —— 真实 PP/dispatch/THR 快照反序列化（2026-12-03 22:47）

E24 之后补齐“表必须是真的”这一环。`faee_probe` 的 `e25snap` stage 在 `ddg` 入口写 `brk #0`，从 `SIGTRAP`/`ucontext` 抓真机 `x21/x26/x27/sp`，dump 出 0x20000 字节 PP、0x20000 字节 dispatch、0x200 字节 THR 以及加载基址/heap_base 元数据，然后恢复原指令。`e25_snapshot.py` 用 meta 里的 `bias_app=0x70e5644000` 同地址加载 `libapp.so`，把三块表写回真机 untag 地址，无需重定位表内绝对代码地址和 tagged 指针。

验证结果 **9/9**：schema/大小/覆盖 4/4；PP/dispatch/THR 内存逐字节一致 3/3；4 个真实 PP getter 读真实快照槽 4/4；3 个真实 dispatch 表项命中 `blr` 目标 3/3。关键修复包括：只要求 4KB 页对齐的 `load_native()`（真机 bias 非 64KB 对齐）、`PARK` 避开栈映射、补 HEAP 映射、`THR+0x48` 写 0 以走快路径而不是沿用快照的 `0xffffffffffffffff` 进冷路径。

这消除了 E20/E23/P7 在这三张表上的“手工构造/验证桩”限制：现在 PP/dispatch/THR 表体来自真实 isolate 现场，并由真实 libapp.so 机器码读出真实值。

### E26 —— PP 堆对象引用图一跳闭环（2026-12-03 23:02）

E25 之后，PP 槽虽然指向真机地址，但对象体还没进沙箱。E26 在真机 `e26graph` stage 中遍历 PP 的 16384 个槽，按 tagged 指针去重 dump 出 9200 个对象（457680 字节）；对象头用已实证的布局解析：`size_tag=(tags>>8)&0xF`，大小 = `size_tag*16`，`cid=(tags>>12)&0xFFFFF`。变长字符串按 `length` 推算，6 个非字符串变长对象只保留 0x100 fallback 窗口并如实标记。

离线 `e26_graph_replay.py` 在同一个真机基址上映射约 6.2 MB heap，把对象按原地址写回，再写回 PP/dispatch/THR。**7/7 PASS**：对象记录完整、9200 对象逐字节一致、PP 中 15267 个 heap tagged 槽全部解析到对象图、4 个真实 PP getter 返回值全部解析到真实对象体、dispatch 3/3 回归通过。

这让 PP 槽从裸地址升级为可解析的对象引用；但只覆盖一跳，未沿对象字段做传递闭包。

### Unidbg 侧 U1–U8 达成（2026-12-04）

按 `docs/POSITIONING.md` 的分工（DAE/AOTopsy/Blutter 做静态分析，FAEE 做独立执行与动态调试），Unidbg 子项目已完成 U1–U8：

- U1–U4：Unidbg 独立执行 ARM64、加载 Flutter SO、恢复真机对象、独立执行 `ddg` 18/18 真机一致。
- U5–U7：参数/返回值现场可观察、条件断点/单指令/步过/跑到地址、调用链追踪与内存查看（`DebuggerTest` 12/12）。
- U8：`ExternalStaticImporter` 导入 Blutter `// ** addr:` 注释与 DAE/AOTopsy JSONL，统一 `faee.functions/v1` 清单，驱动地址定位与断点，静态结果一律 `unverified` 禁止直接调用。

修复了 `FaeeDebugger` 三个真实缺陷：入口断点被 `stepOffAt` 跳过、step/runUntil 控制状态被 `run()` 清空、缺 `park()` 预设落点。全量 Maven 32/32 通过。

当前缺口：U9 跨 App（LocalSend 端到端）、U10 发布；Dart 对象仅覆盖 String/Array/Instance/Closure，复杂对象参数函数仍未端到端执行。

### 仍缺的核心一环（E30 后）

- **复杂函数运行时分配（任务 #87，进行中）**：设备在线重取快照后，E27 的 `main` body 已从 15→38 指令越过 `0x610` 卡点（THR 0x800 生效），新卡点是 `0x6f006803a8`——分配器在 dump 范围外新分配的对象，属 Dart 运行时分配问题，需补堆分配器/分配回放。E28 对象字段闭包缺口已实证修复：BFS 后 408/408 全解析、可达闭包 9224/9224、0 缺口。
- **真机快照现场端到端已验证（E30）**：真机 E25/E26 完整现场（PP/dispatch/THR 0x800/9224 对象/同地址 bias）原样搬进 Unicorn，调用 ddg wrapper 与真机 truth **18/18 逐值一致**——证明真机 dump 快照语义可用。但 ddg 是纯整数函数，复杂对象函数仍需攻运行时分配。
- **dispatch 目标展开**：目前验证到 `blr` 命中真实表项，尚未展开目标函数体做完整语义回放。
- **跨 App 端到端**：LocalSend 加载器已验证，但缺真机入口绑定和该版本的 PP/dispatch/对象布局适配。
- **Dart 级对象覆盖**：目前只解 String cid 94/95，Array/List/Map/Instance 未做。

## 明确的边界（避免目标漂移）

- "脱离原 App 完整启动流程"**不等于零真机依赖**：当前仍需一次真机 dump 提供对象快照；完全离线是后续目标。
- 断点/状态查看在**机器码层**，不等于 Dart 源码级局部变量。
- 与 unidbg 的分工：unidbg 脱机调用的是 JNI so（Android 系统层），本项目要脱机调用的是 Dart AOT 函数（Dart VM 层）；两者共用 Unicorn 底座，但运行时依赖不同层。
- 不修改 `faee_host.c` 基线；扩展能力通过 stage 注入与 fail-closed 机制实现。

## 与主工具链的关系

- 主工具链（`sandbox` 子命令，v1.1.x）：真机 dump → decode → Unicorn 重放，是第一阶段目标的**工程化载体**。
- `unicorn_poc/`：验证地基与推进"真实业务函数端到端 + 动态调试"的**实验场**。
- 两者共享 profile 与对象布局模型；PoC 验证通过的机制再进入主工具链。
