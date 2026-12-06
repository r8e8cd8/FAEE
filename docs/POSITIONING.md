# FAEE 项目定位与总体设计

> 权威口径：本文定义 FAEE 是什么、和静态分析工具如何分工。技术路线见 [`UNIDBG_ROADMAP.md`](UNIDBG_ROADMAP.md)。

## 一、项目定位

FAEE：Flutter AOT 独立执行与动态调试框架。

核心定位：

> 借鉴 Unidbg 的设计思路，复用其底层 Native 模拟执行能力，面向 Flutter/Dart AOT 增加独立执行、参数控制和动态调试能力。

我们不打算重新开发一个 IDA，也不打算重复开发 Blutter。目标是：别人负责分析出 Dart 伪代码，FAEE 负责让这些 Dart 函数脱离原 App 独立运行，并且能够像 Unidbg 一样调试。

## 二、工具分工

### 静态分析层（DAE / AOTopsy / Blutter）

- 定位 Dart 函数、恢复函数名称和伪代码
- 分析 CFG、调用关系、指令地址和对象信息

相当于 **IDA**：解决"代码在哪里、大致做什么"。

### 核心执行层（FAEE）

- 独立加载和执行 Dart AOT 函数、自定义函数参数、获取真实返回值
- 查看内部参数和对象、断点/单步/寄存器/内存观察、调用链与执行过程追踪

相当于 **Unidbg**：解决"代码如何运行、运行过程中发生什么"。

## 三、最终想实现什么

以一个 Flutter App 中的加密函数为例：

1. **静态分析**：用 DAE 找到目标 Dart 函数，获得伪代码和机器指令地址。
2. **导入 FAEE**：把函数地址、代码范围、对象信息、调用约定导入执行框架。
3. **独立执行**：不启动原始 Flutter App，构造运行环境，主动调用目标函数并传入自定义参数。
4. **动态调试**：函数内部设断点，单步，查看寄存器、内存、参数及 Dart 对象。
5. **重复分析**：修改输入参数，多次执行，对比中间状态和返回值。

## 四、必须解决的核心技术问题

| 模块 | 需要解决的问题 | 当前状态 |
|---|---|---|
| Dart Runtime | VM、Isolate、线程和运行状态 | 真机 dump 快照恢复（U3），未模拟完整 VM |
| Dart Heap | 对象布局、分配、引用和内存管理 | 9200 对象一跳图回放（E26/U3），未模拟分配 |
| Snapshot | AOT Snapshot、Object Pool 解析 | PP/dispatch/THR 真机快照（E25）+ 对象图（E26） |
| Dart Call Engine | 函数调用约定、参数构造、返回值 | `smi-stack-arg0` 真机验证（U4），其他约定逐个验证 |
| ARM64 执行 | 复用 Unidbg / Unicorn | Unidbg 0.9.9（U1）+ Unicorn 双引擎 |
| Debugger | 断点、单步、寄存器、内存追踪 | U6/U7，12/12 测试 |
| 静态分析对接 | 伪代码、函数地址、指令地址映射 | U8，Blutter/DAE/AOTopsy 产物导入 |

**特别注意**：不能只加载 `libapp.so` 和 `libflutter.so` 就认为能够运行 Dart 函数。Dart Runtime 和运行时状态是必须解决的关键。

## 五、开发路线

| 阶段 | 目标 | 成功标志 | 状态 |
|---|---|---|---|
| 第一阶段 | 静态分析对接 | 能识别并导入真实 Dart 函数 | ✅ U8 |
| 第二阶段 | 单函数独立执行 | 自定义参数，得到正确返回值 | ✅ U4/U5（ddg 18/18）；加密/哈希原语端到端还原 40/40（见 `docs/CRYPTO_E2E.md`），闭源 App 黑盒还原 40/40（真机唯一真值，无源码，见 `docs/CRYPTO_BLACKBOX.md`） |
| 第三阶段 | 内部动态调试 | 断点、单步、寄存器和内存观察 | ✅ U6/U7 |
| 第四阶段 | Dart 对象调试 | 能识别和查看真实 Dart 对象 | ⚠️ U3 部分（String/Array/Instance/Closure 解码，非全部类型） |
| 第五阶段 | 通用化 | 适配不同 Flutter/Dart AOT 版本 | ✅ U9（两个 App 版本偏移全部由符号表生成；AOT 叶子 truth 4/4；边界见 §9–§10） |
| 第六阶段 | 工具化 | 形成完整的 Flutter AOT 调试框架 | ✅ U10（调试器/静态导入/CI 发布准备完成；上线待确认） |

## 六、核心差异化

不需要证明比 DAE 更会恢复伪代码。需要证明：

- DAE 能找到的函数，FAEE 能否独立执行？
- 别人只能静态阅读的代码，FAEE 能否主动传参？
- 别人只能看到反汇编的代码，FAEE 能否在内部断点？
- 别人只能推测运行过程，FAEE 能否观察真实的寄存器、内存和 Dart 对象？

这才是项目的竞争力。

## 七、当前最重要的里程碑

**DAE → FAEE → 独立执行 → 内部断点**：选一个真实 Flutter AOT 应用中的简单 Dart 业务函数，用 DAE 恢复伪代码和函数地址，把目标函数交给 FAEE，脱离原 App 构造环境并调用，验证自定义输入和返回值，在函数内部设断点查看执行状态。这条链路成功，才算证明 FAEE 的核心价值。

**当前进展**：以 BilldDesk `ddg`（fn=00398381）为真实目标，静态绑定入口 → Unidbg 独立执行 18/18 真机一致 → 入口/inner 断点、条件断点、单步、步过、调用链、内存查看全部跑通（U4 + U6/U7 验收）。静态产物导入路径见 U8（`ExternalStaticImporter`）。

**最终愿景**：做一个面向 Flutter/Dart AOT 的 Unidbg——不是单纯反编译 Flutter，也不是单纯模拟 ARM64，而是把静态分析、独立执行和动态调试结合起来，让开发者像分析 Native SO 一样，主动调用、观察和调试 Flutter App 内部的 Dart 业务函数。

## 八、能力边界：真机快照恢复 vs JIT 动态区（E38 实证）

攻坚 `main` body（`0x7bf780`）的过程中得到一条决定性结论，明确了 FAEE 快照式路线的能力边界：

- **可行的能力（E34 实证）**：在真机任意断点现场 dump 完整寄存器 + 栈窗口 + 堆/isolate 内存，把这份同址快照原样搬进 Unicorn，从断点 PC 精确恢复并继续执行。这条链路稳定、可复现，是 Unidbg 式调试的核心能力。
- **不可行的目标（E38 实证）**：用**一次**真机快照离线跑完含 Dart JIT 的长函数（如 `main` body）。同一 App、同一 trap 现场、同一 replay 逻辑，连续抓取两次快照，回放推进 313 vs 113 条且卡点类型不同（READ vs FETCH）；两次 ISO dump 非零页 644 vs 387、内容 md5 不同。原因是 Dart JIT 代码按运行时 profile 动态生成，每次运行的代码布局与对象图都不同——静态快照无法覆盖，盲目扩大 dump 窗口（16→32→64MB）也无效。
- **结论与路线收敛**：端到端 truth 对照应限定在**解释执行/AOT 静态代码**的业务函数（E30 的 `ddg` wrapper 18/18 即金标准）。含 JIT 的长函数不追求"一次快照跑到底"，而采用"**真机断点现场恢复 → 离线重放到下一个缺口 → 需要时回到真机再抓**"的迭代式调试。FAEE 的定位是调试工具，不是用一次 dump 复现整个 Flutter 运行时的模拟器。
- **跨设备复核（U9，非验收）与边界工具化**：换到 Pixel 6 / Android 13 后，真机 truth 仍可取得，但同一零参数现场离线回放停在 172 条指令。反汇编定位到 `libflutter` 的 PLT/GOT 间接跳转 `br x17` 指向 `0x73b23b63d0`（不在任何静态段内，是运行期 JIT 代码），再次印证 E38 边界、非快照漏 dump。该判定已工具化进 `e34_trap_restore.py`：取指失败目标落在静态可执行段外即标 `verdict=E38_JIT_BOUNDARY`，与可补页的漏 dump 区分开。**因此跨 App truth 4/4 绑定原验证设备，不宣称跨设备/跨 OS 版本通用**；详见 `docs/U9_ACCEPTANCE.md`。

## 九、跨 App / 跨版本进展（U9，已完成）

- **已打通**：LocalSend 1.19.0（Dart 3.11.5）与 BilldDesk 0.659.0（Dart 3.10.8）的版本相关偏移全部由符号表生成（`gen_probe_config.py` → `faee_probe_config.h`），探针不再把 VM API/flag/THR/LSE 地址写死在 C 源码里；同一份 `faee_probe.c` 编译出两个变体。
- **真机证据**：LocalSend 侧 `e9closure` 扫出 478 行/204 个 App 私有函数；`e9invoke _parseEntry 's:feat: add dark mode'` 取得真机字段 truth（category=0、scopes=[]、breaking=0、text="add dark mode"）；`e25snap` 在 `_parseEntry` 入口抓到完整现场（PP/dispatch/THR/32MB heap/64MB ISO/Dart SP 栈窗口）。
- **离线进展**：同一现场在 Unicorn 上恢复并推进到 118080 条指令（期间补齐 x15 栈窗口、向下 ISO 窗口、tagged 别名、LSE flag、SVC CPU 兼容）。
- **端到端 truth 达成（U9.3）**：`_parseEntry` 路线确实撞上 E38 的 JIT 边界；随后改选真正 AOT 静态代码的零值参数闭包 `_emptyPatterns@939519251`，在真机 `e9invoke + FAEE_DUMP` 取得 truth（cid=86、ToString=`{}`、返回对象 0x20 字节原始字段），用 `e25snap ... z:` 抓入口现场，Unicorn 从现场恢复并执行 **788 条指令**后停在函数返回点，返回对象 `cid=86` 且对象头限定的 0x20 字节与真机逐字段一致（`--truth` 校验 `raw_obj=True, cid=True`）。连续两次独立运行均通过。
- **truth 矩阵（4/4）**：用 `e10sig` 全量筛出 49 个零值参数闭包，再挑 4 个返回对象类型不同的 AOT 叶子做端到端对照，全部通过：`_emptyPatterns`（788 指令 / cid=86 / `{}`）、`_emptySymbols@939519251`（788 / cid=86 / `{}`）、`_sl_rule@1044013397`（748 / cid=10327 / `PluralCase.OTHER`）、`_newEmpty@3099033`（763 / cid=88 / `{}`）。覆盖 intl 包两个闭包、intl plural rule 枚举、dart:_compact_hash 空表，说明恢复链路不是只为单个函数调参。报告 `unicorn_poc/u9_out/u9_truth_matrix_report.json`。
- **可复现入口**：`py -3.12 unicorn_poc/u9_e2e.py` 单目标；`py -3.12 unicorn_poc/u9_e2e.py --matrix` 跑四目标矩阵，`--matrix --aggregate-only` 离线汇总已有报告（不碰设备）。
- **边界不变**：该 truth 针对 AOT 静态代码叶子函数；含 JIT 的长函数（如 `main` body、`_parseEntry` 的正则路径）仍按第八节做迭代调试，不宣称一次快照端到端通过。E30 的 ddg 18/18 仍是复杂对象函数的金标准。

## 十、U9 直接调用尝试与发布口径（v1.2.0）

为避免 `Dart_InvokeClosure` wrapper 及其运行期生成代码，本轮在 `e34_trap_restore.py` 中增加了 AOT 直接调用模式（`--direct-entry-vaddr` / `--direct-x0` / `--direct-x1` / `--direct-arg-on-stack`），并补上 `FLAG_interpret_irregexp` 设置、`ThrowExceptionHelper` 捕获 hook 与执行尾迹记录。对 `_parseEntry` 的 AOT 函数体（`0xbb4c14`）和 wrapper（`0xbb4be4`）分别直调，均落入 `dart::ThrowExceptionHelper` → `dart::StackFrameIterator::NextFrame()`，最终因假栈帧上的野指针读失败；没有取得真机 truth。这与 E38 的结论一致：缺口不在参数传递或寄存器恢复，而在离线快照无法复现运行期生成代码与异常/栈展开所需的 VM 状态。

因此 v1.2.0 的发布口径是：**宣称已具备跨版本快照恢复、断点现场离线执行、真实 AOT 静态代码函数端到端 truth（E30 ddg 18/18、U9 LocalSend 四个 AOT 叶子闭包 4/4 逐字段一致）和完整的调试器能力；不宣称含 JIT 的任意 Dart 长函数可一次快照端到端重放；U9 的 4/4 绑定原验证设备，不宣称跨设备/跨 OS 版本通用。**

## 十一、U11 VM 自初始化路线：关卡 A 边界（2026-12-05 实测）

为绕开 E38「一次快照盖不住 JIT 运行期代码」的边界，按 Unidbg 补环境思路尝试第三条路：
不依赖真机快照，在 Unidbg 内复刻 `faee_host.c` 独立初始化 Dart VM，让运行期状态在模拟器内产生。
蓝本是真实的——`faee_host.c` 在真机上不依赖 App 进程即可初始化 VM 并调用私有函数（E2–E4/E9/E13）。

实测结论：**关卡 A（`Dart_Initialize` 返回 NULL）在 Unidbg 0.9.9 上不可达**。SVC 轨迹显示
`Dart_Initialize` 内部发出 `mmap(addr=0, len=0x1fffff000≈8GB, prot=PROT_NONE)`——这是 Dart
为压缩指针堆保留的连续地址空间；而 Unidbg 的 `Memory.mmap2` length 是 32 位 int，无法表达 ≥4GB，
被截断成 size=0 触发 `UC_ERR_ARG`。根因工具化为 `GateAResult.blocker=LARGE_MMAP_UNSUPPORTED`，
由实测 `lastMmapLen` 判定，不伪造通过。这是模拟器内存 API 的能力上限，不是漏采集或配置错误。

因此 E38 的边界不变，并新增 U11 边界：**「在 Unidbg 内独立重建完整 Dart VM」当前不可行**；
长函数仍按第八节做「真机断点 → 离线重放 → 回真机再抓」的迭代调试。快照路线零改动、Maven 34/34 无回归。
阶段 0（`.vm.json` 同源偏移）与阶段 1 骨架保留，可作为将来 Unidbg 支持 64 位 mmap 后的起点。
详见 [`U11_VM_MODE.md`](U11_VM_MODE.md)；**一手字节码证据与误判排除清单见
[`U11_GATE_A_MMAP_ROOTCAUSE.md`](U11_GATE_A_MMAP_ROOTCAUSE.md)**——在重开 U11 前必读。

## 十二、U11 关卡 A 重开实测：mmap 墙已破，撞上更深的墙（2026-12-05）

根因档案 §6 给出重开条件 2「后端 mmap API 原生支持 64 位 length」。实测确认该条件**已经满足**：

- `Backend.mem_map(long, long, int)` 与 Unicorn `uc_mem_map` 的 size 都是 64 位；
  截断只发生在 Unidbg 的 `Memory.mmap2(JIIIII)` 抽象层及其 syscall handler 的 `Number.intValue()`。
- 0.9.10-SNAPSHOT 的 `Memory.mmap2` 仍是 int，条件 1 未满足；但不需要等它——可从 syscall 层拦截。

实现（补环境，不标 clean）：

- `LargeMmapSyscallHandler` 继承 `ARM64SyscallHandler`，override `handleSyscall`：
  nr=222（mmap）length≥4GiB 时用 `backend.mem_map` 直接映射，nr=215（munmap）length≥2GiB 时用
  `backend.mem_unmap`；写回 x0 后返回 true 消费，绕开 int 截断路径。
- `FaeeAndroid64Emulator` override `createSyscallHandler` 注入上述 handler；`FaeeEmulator(name, true)` 启用。
- 实测可用基址（U11MmapBaseTest）：`0x80000000`/`0x200000000` 失败，`0x100000000`(4GiB) 成功。
- 每一笔拦截进 `EnvLedger`（SYSCALL / large_mmap_64bit，非白名单）。

结果（如实记录，未伪造通过）：

- **mmap 墙已破**：8GiB PROT_NONE 区映射成功；`Dart_Initialize` 的 SVC 轨迹从 11 条推进到 28 条，
  返回值从 `-1`（BackendException 被吞）变成 `0x1`（Dart 业务逻辑错误）。
- **关卡 A 仍未通过**：SVC#28 是 `exit_group(1)` —— Dart VM 在初始化后段主动退出，
  说明撞上根因档案 §6 预警的更深墙（TLS `__emutls` / 线程 / safepoint 信号之一）。
  新 blocker 枚举 `LARGE_MMAP_HANDLED_DEEPER_BLOCKER`（区别于原来的 `LARGE_MMAP_UNSUPPORTED`），
  不再把已处理的 mmap 误报为卡点。
- 边界不变：**「在 Unidbg 内完全脱离真机初始化 Dart VM」仍不可行**；快照路线零改动。
  本轮证明的是"结构性阻塞中的第一堵墙可拆"，不是"关卡 A 通过"。
- 回归：Maven 39/39、inspector 41/41。测试 `U11LargeMmapTest` / `U11MmapBaseTest` 只断言真实结果对象，
  不因关卡 A 通过而伪造绿。

## 十三、U11 关卡 A 真实通过：第二堵墙的三个具体缺陷（2026-12-05）

本节**更新第十一/十二节的"不可行"结论**：第十一节记录的是原始 Unidbg API 上限，第十二节记录的是第一堵墙；
二者都是历史证据，不再是当前边界。关卡 A 现已真实通过：`Dart_Initialize` 返回 `0x0 (NULL)`，
`passed=true`、`blocker=NONE`、svc=52、write/writev 捕获 0 条（没有 FATAL 输出）。

第二堵墙不是抽象的"TLS/线程/信号墙"，而是三个可定位、可修复的具体缺陷：

1. **mmap 返回值写错寄存器（根因）**：`LargeMmapSyscallHandler` 映射成功后调用
   `backend.reg_write(0, base)`；ARM64 下 `UC_ARM64_REG_INVALID=0`、`UC_ARM64_REG_X0=199`，
   所以 X0 没被改写，Dart 把 mmap 入参 `addr=0` 当作返回地址。
   反汇编 `dart::GenericMapAligned`（`0x978fb8`）确认：`aligned_base = RoundUp(base, alignment)`，
   `base=0` 时 aligned_base 仍为 0，`VirtualMemory::Init` 因此 FATAL
   `Failed to reserve region for compressed heap: 0 (Success)`。
   修正为 `Arm64Regs.writeX(backend, 0, base)`，munmap/prctl 的返回值写入同样修正。
2. **Unidbg 0.9.9 的 `prctl` 缺 `PR_GET_NAME(16)` option**（nr=167 本身已实现，但只支持 15/38/41/0x53564d41/0x59616d61）：Dart 调 `PR_GET_NAME(16)` 取线程名，
   默认 handler 抛 `UnsupportedOperationException: option=16`，执行停在第 13 个 syscall。
   已补：向 x1 缓冲写 16 字节线程名并返回 0，其他 option 仍交回默认 handler 真实报错。
3. **保留区内 `MAP_FIXED mmap` 被当成新映射**：Dart 对 compressed heap 子区间发
   `mmap(addr=0x100000000, len=0x80000, prot=3, flags=0x32)`，Unidbg 默认路径对已映射地址
   `mem_map` 失败。已补：MAP_FIXED 且落在保留区内时等价改成 `mem_protect`，保持 Linux 替换语义。

补环境账本（7 笔，`clean=false`）：原 init_array / 两个 flag / RWX params 页 / entropy stub /
large_mmap_64bit，新增 `prctl_PR_GET_NAME` 与 `mmap_fixed_remap`。**关卡 A 通过不等于 clean**。

验证：`U11LargeMmapTest#testGateAPassedWithLedger` 断言 `errorPtr==0`、`passed==true`、
`blocker==NONE`，并强制要求账本含 large-mmap / prctl / `clean=false`；
`U11WriteTraceTest` 的 iovec 解析单测继续通过。Maven 42/42；inspector 本环境离线自检 38 项全 ok
（37 passed / 1 skipped，ReplayTests 因缺 unicorn 整类跳过；装 unicorn 的环境历史 41/41）。

**当前边界（收紧）**：已证明"模拟器内可独立初始化 Dart VM"，但尚未证明"独立 VM 内任意 Dart 函数
传自定义参数后的返回值与真机一致"；目标 1 仍为部分达成。下一步是把函数级调用接到初始化后的 VM 上，
先做零参数叶子函数与真机 oracle 比对。

## 十四、U11 函数级真值：独立 VM 内 AOT 叶子 4/4（2026-12-05）

上一节承诺的"零参数叶子与真机 oracle 比对"已经完成，**全程不依赖真机快照**：

- 在已初始化的 VM 内补齐 `faee_host.c` 的后续流程：DLRT 三个 BSS 槽按 stream header 定位并写入官方函数地址、
  `Dart_CreateIsolateGroup` → `EnterScope/ExitScope` → `ExitIsolate` → `Dart_IsolateMakeRunnable` → `EnterIsolate`。
- `package:intl/*` 两个库 URL 在 AOT 快照中 `Dart_LookupLibrary` 查不到；`dart:core`、`dart:_compact_hash`、
  root library 可查到。叶子是 Closure 不是顶层方法，`Dart_Invoke` 会报 `NoSuchMethodError`，
  因此复刻 E9.3b：在 compressed heap 上按 8 字节扫对象头找 `cid=57 Closure`，
  用 `Dart_InvokeClosure` 调官方入口。
- 4 个 U9 零参数叶子在独立 VM 内全部与真机 truth 逐字段一致：

| 函数 | cid（实测/真机） | ToString | 0x20 字节原始对象 |
|---|---|---|---|
| `_emptyPatterns` | 86 / 86 | `{}` / `{}` | 一致 |
| `_emptySymbols@939519251` | 86 / 86 | `{}` / `{}` | 一致 |
| `_sl_rule@1044013397` | 10327 / 10327 | `PluralCase.OTHER` | 一致 |
| `_newEmpty@3099033` | 88 / 88 | `{}` / `{}` | 一致 |

复现：`U11FunctionInvokeTest#testLeafTruthMatrix`（Maven 45/45）。
补环境账本继续如实入账（DLRT patch、isolate、scratch 页等），`clean=false`。

**当前边界（再次收紧）**：这证明"独立 VM 可真实执行 AOT 零参数叶子并与真机逐字段一致"，
但**不**证明自定义参数、JIT/运行期生成代码、跨 App 任意函数均可执行。
下一步是带参数调用（先 int/String 叶子）与 JIT 边界测量。

## 十五、U11 自定义参数传递：int 生效、String 抵达，堆分配型函数遇新墙（2026-12-05）

上一节承诺的"带参数调用"已完成第一阶段，`U11ArgInvokeTest`（Maven 47/47）如实记录：

- 在 `DartVmRuntime` 增加 `invokeClosureWithArgs`：把 `Number` 用 `Dart_NewInteger`、
  `String` 用 `Dart_NewStringFromCString` 构造成真实 `Dart_Handle`，写入 scratch 参数数组，
  再走官方 `Dart_InvokeClosure(slot, argc, args)`。所有 handle 在 `EnterScope/ExitScope` 内构造，不伪造返回值。
- **int 参数（参数敏感函数）真实生效**：
  `max(3,7) → 7`、`max(10,2) → 10`（dart:math 的 `max<T extends num>`）。
  返回值随实参变化且符合 Dart 语义，证明整数参数真的影响了函数执行。
- **String 参数真实抵达 Dart 调用点**：给零参数叶子 `_emptyPatterns` 传 `"z:"`，
  Dart 官方 `NoSuchMethodError` 精确打印 `Tried calling: _emptyPatterns("z:")` 与
  `Found: _emptyPatterns() => Map<String, Map<String, String>>`——证明我们构造的 String handle
  被正确识别为 1 个实参且被 Dart 正确计数（不是被吞掉、不是伪造成功）。
  - 附带纠偏：U9 truth matrix 里的 `"z:"` 是 E25 断点现场寄存器里的字符串常量，
    **不是**这些叶子的实参；叶子本身是零参数函数（Dart 报错签名已证实）。
- **新墙（如实记录，不掩盖）**：`_parseEntry("feat: add dark mode")`（真机 truth 见 `truth_feat.json`）
  触发 Dart `../../../flutter/third_party/dart/runtime/vm/object.cc: 9223: error: unreachable code`，
  随后 `Dart_IsError` 读 handle=1 触发 `UC_ERR_READ_UNMAPPED`，`error` 无法读取。
  推断是 String 参数进入 `package:localsend_app` 的堆分配/复杂对象构造路径时触发 Dart 内部断言，
  与 U11 关卡 A 的 mmap 墙、零参数叶子路径均不同。此函数**未**纳入 truth 断言，不宣称通过。

**当前边界**：独立 VM 已证明"零参数 AOT 叶子 4/4 逐字段一致 + 参数构造/传递机制 2/2 生效"。
尚未证明"堆分配型参数函数（String→复杂对象）+ JIT"与真机一致。下一步：定位 `unreachable code` 的具体
Dart 对象路径（先用 int→int 的更浅参数敏感函数扩大样本，再攻 `object.cc:9223`），并测量 JIT 边界。

## 十六、U11 业务函数真值闭环：_parseEntry 9/9（2026-12-05）

上一节留下的 `object.cc:9223 unreachable code` 墙已破，靠复用真机 E12 的既有结论而非新猜测：

- **根因与解法（E12 已证）**：`object.cc:9223` 是 `dart::Function::CreateNameArray` 的 UNREACHABLE，
  由 RegExp 的 AOT 特化路径（`CreateSpecializedFunction`）触发；置 VM 级 `FLAG_interpret_irregexp=1`
  让 RegExp 走解释执行即可绕过。真机 `e12_parseentry_fix_raw.log` 已验证 `_parseEntry` 返回
  `Instance of 'ChangelogEntry'`。Java 侧 `DartVmRuntime.patchFlags()` 早已实现该 flag，
  前几轮测试传了 `interpretIrregexp=false` 才撞墙——本轮改传 `true` 即通。
- **字段级解码（复刻 faee_host.c E13.2 + E14.1 C7 修正）**：新增 `ChangelogFields` /
  `decodeChangelogEntry`，只读解引用 compressed heap：
  - category = enum 实例 `+0x08` 的 **int32 原始值**（不是 SmI>>1；+0x04 恒 0 是陷阱）；
  - scopes = GrowableObjectArray `+0x0c` length、`+0x10` data → Array elements，按 length 截断裂余 null 槽；
  - breaking = Bool 单例 `+0x08` 字节；text = OneByteString 直接读字节。
- **9 组自定义 String 实参真值矩阵**（`U11ArgInvokeTest#testParseEntryTruthMatrix`，同一 VM 连续调用）：

| 输入 | category | breaking | text | scopes |
|---|---|---|---|---|
| `feat: add dark mode` | 0 | 0 | add dark mode | [] |
| `fix: crash` | 3 | 0 | crash | [] |
| `security: urgent` | 1 | 0 | urgent | [] |
| `random text` | 4 | 0 | random text | [] |
| `feat(ui)!: breaking change` | 0 | 1 | breaking change | [ui] |
| `fix(android, ios): mobile crash` | 3 | 0 | mobile crash | [android, ios] |
| `perf: speed up` | 2 | 0 | speed up | [] |
| `i18n: translate` | 0 | 0 | translate | [i18n] |
| `docs: update readme` | 4 | 0 | docs: update readme | [] |

全部与真机 `flutter-aot-inspector/e2e_validation_report.json` 的 `expected` 逐字段一致 **9/9**。
`rawObjHex` 与真机 E13 dump 的对象头/字段指针也逐字节一致。
Maven **49/49**；补环境账本 12+ 笔、`clean=false`；`interpret_irregexp` 本身是 VM 级全局 flag 改动，已入账。

**当前边界（收紧）**：这是"传参 → 独立 VM 执行 → 对象解码 → 真机真值比对"的真实业务函数闭环，
但只在 **LocalSend 3.11.5 的 `_parseEntry`** 上成立；flag 偏移、cid 布局、wrapper 都随 Dart 版本变化，
跨 App/跨版本需重新定位（目标 4）。JIT/运行期生成代码仍未验证。下一步：把 9/9 闭环迁移到第二个
Dart 版本（eBay 3.6.2）以验证执行层通用性，再测 JIT 边界。

**终局口径**：用户终极目标"研究好后脱机、不用手机"在**该函数级**已达成——执行与真值都脱离真机完成；
真机只在"一次性采集 truth / 定位偏移"时用到，运行期 0 真机依赖。不把它夸大为"任意 App 任意函数脱机"。

## 十七、U11 跨 Dart 版本执行链：eBay 3.6.2 独立 VM 真实跑通（2026-12-05）

上一节提出的"迁移到第二个 Dart 版本"已完成第一阶段，结论分两层：

**1. 发现并修复一个真实的版本差异（不是猜值）**

- 用 eBay 3.6.2 的 profile + 二进制直接跑关卡 A，首轮报错
  `Dart_Initialize: Invalid Dart_InitializeParams version`——Java 侧把 `version=9` 写死了。
- 查 Dart 官方头文件 `dart-lang/sdk/3.6.2/runtime/include/dart_api.h`：
  `DART_INITIALIZE_PARAMS_CURRENT_VERSION = 0x8`（3.11.5 是 0x9）；前 0x18 字节布局一致，
  `entropy_source` 仍在 0x70。
- 修法是把版本做成 **profile 字段** `initialize_params_version`，由
  `gen_probe_config.py` 按 Dart 版本表写入，`VmOffsets` 读取（旧 profile 缺省 9），
  `DartVmRuntime.callDartInitialize` 不再硬编码。三份 `.vm.json` 均已补该字段。
  `eBayVmOffsetsTest` 断言 3.6.2=8 / 3.11.5=9，防止回归。

**2. eBay 3.6.2 上真实执行（不是静态推断）**

`U11CrossVersionRuntimeTest`（SO 不入库，缺文件跳过；本地实际执行）：

- 关卡 A：`Dart_Initialize` 返回 NULL、`blocker=NONE`、svc=53；
  8GiB mmap 拦截 1 次、MAP_FIXED→mprotect 1 次、PR_GET_NAME 1 次，账本 12 笔、`clean=false`。
- `dart:_compact_hash::_newEmpty` 经 compressed heap Closure 扫描 + 官方 `Dart_InvokeClosure` 返回 `{}`。
- `max(3,7)→7`、`max(10,2)→10`：`Dart_NewInteger` 构造的实参在第二个 Dart 版本上同样影响返回值。
- 根库 URL 探测为 `package:motorsapp/main.dart`，`dart:core` / `dart:_compact_hash` 可查到。

**3. 诚实边界（不能写成"真机 truth 跨版本通过"）**

- eBay 没有采集真机 oracle；这里断言的是**跨 Dart 版本语义一致性**，不是逐字节真值。
- 实测 cid 明显不同：`_newEmpty` 在 3.6.2 是 **20683**，在 3.11.5 是 **88**；
  对象布局、flag 偏移、cid 表都随版本变化，不能把 LocalSend 的解码器直接套过去。
- JIT / 运行期生成代码仍未验证；目标 1 维持 ⚠️ 部分达成。
- Maven **51/51**；inspector 本环境离线自检 38 项全 ok（37 passed / 1 skipped）。

**下一步**：在 eBay 3.6.2 上采集一组真机 oracle（复用 E9/E13 流程），把 LocalSend 的
9/9 逐字节真值矩阵迁移过去；之后才测 JIT 边界。

## 十八、eBay 3.6.2 真机 oracle：跨版本逐字节闭环（2026-12-05）

上一节"eBay 无真机 oracle"的边界已推进：真机 Pixel 6 只用于**一次性采集真值/定位偏移**，
运行期仍 0 真机依赖。

- **探针自动跨版本生成**：`host/faee_host/gen_ebay_probe.py` 读 `ebay-arm64.vm.json`，
  把 `faee_host.c` 中的 32 个 VM API、4 个 snapshot 符号、3 个 flag、null sentinel、
  DLRT 三槽、Dart_Initialize 指纹全部替换；`dart_api.h` 的 version 宏改为 8。
  每处替换断言命中次数（NULL_SENTINEL 必须 7 处、指纹必须 32 字节），不手改 3000 行源码。
  生成物写到临时构建目录，不入库。
- **真机执行（不启动 App，只 dlopen SO）**：部署到 `/data/local/tmp/faee_ebay/`
  （与 LocalSend 现场隔离），`e9base` 显示 3.6.2 指纹通过、version=8、
  `Dart_Initialize` 返回 NULL、isolate+makeRunnable 全通。
- **采集结果**（`host/ebay_e9*_raw.log`、`unicorn_poc/u9_out/ebay_truth.json`）：
  - `_newEmpty`：真机 cid=**20683**、ToString=`{}`、返回对象 0x20 字节
    `1cb30c05000000004902c80200000000000000006902c8020000000000000000`
    ——与 Java 独立 VM 输出**逐字节一致**。
  - `max(3,7)→7`、`max(10,2)→10`：真机返回值与独立 VM 一致（SmI 无堆对象，仅断言 ToString）。
- `U11CrossVersionRuntimeTest` 现在读 truth 文件强制断言 cid/ToString/raw；Maven **51/51**。

**边界（收紧）**：cid=20683 与 LocalSend 的 88 不同，证明对象布局随 Dart 版本变化，
LocalSend 的 `ChangelogEntry` 解码器不能套到 eBay；eBay 的复杂业务函数真机 oracle 尚未采集，
JIT 仍未验证。目标 1 维持 ⚠️ 部分达成；但"第二个 Dart 版本上也有真机逐字节 truth"已成立。

## 十九、闲鱼 2.19.6：符号源与 APK SO 不对齐，关卡 A 未通过（2026-12-05）

按计划阶段 4 接入第 4 个 App（闲鱼 v7.23.61，Dart 2.19.6）。配置层做了正确的事：
官方 `dart_api.h` 宏写入 `initialize_params_version=7`；Dart 2.19.6 没有 DLRT / LSE 符号，
4 个字段按既有降级口径写 0、消费方跳过；32 个 VM API 与 4 个 snapshot 全部由官方符号表生成。

**但执行层失败，且不伪造通过**：

- 官方 `symbols_2.19.6.zip` 的带符号 libflutter.so（153MB）与 APK 内 libflutter.so（10MB）
  虽然都自称 Dart 2.19.6，却属于不同构建，代码段布局不同。
- 符号表 `Dart_Initialize@0x818a90` 在符号化 SO 里确为入口（`cbz x0` → `cmp w8,#7` → `Dart::Init`），
  在 APK SO 的同一地址却是另一个函数的中间（`cbnz` / `bl` / `ret`）。
- 实测 `Dart_Initialize` 立即返回 -1、svc=0，根本没进入 VM 初始化路径；`U11IdlefishRuntimeTest`
  把这一已知阻塞固化为可执行断言（并断言配置层 version=7 / DLRT 全 0 正确）。

这划出一条真实边界：**U11 静态偏移路线成立的前提是"符号源与被测二进制同构建"**，
指纹校验就是这道闸门。此前 3 个 App 满足该前提，闲鱼是首个反例。
后续若要支持这类 App，需要做 stripped SO 的符号恢复/二进制匹配，成本远高于换 profile；
当前不承诺、不把 -1 解释成成功。完整证据与复现命令见
`docs/IDLEFISH_SYMBOL_MISALIGNMENT.md`。Maven 新增 1 项诊断测试（52/52）。

## 二十、Q1 收口：null_ 不需要恢复，无符号接入的最后一块未知数消失（2026-12-06 晚）

此前的口径把「无符号引擎接入」拆成 6 个硬骨头，N1 消融后剩 1.5 个：`null_`（642 refs、无名字锚）
与 `reverse_pc_lookup`（0 refs）。本轮实测把 `null_` 从「待恢复」改写为「**根本不需要**」。

**关键洞察**：引擎只用 `null_` 取运行时值的高 32 位作为 compressed-heap 基址（低 32 位仅打印）。
而这个基址就是 FAEE 自己在关卡 A 拦截 8GiB mmap 时分配的 `lastAddr()=0x100000000` ——
由执行器决定、零符号依赖、零 Dart 对象分配，不必从 Dart 反推。

**实证链**（每步都有真值背书，不是「看起来像」）：

1. 两版本等价性：LocalSend 3.11.5 与 eBay 3.6.2 上，`null_` 哨兵 / `Dart_NewStringFromCString`
   对象指针 / 8GiB reserve 三者推出的 heapBase 均为 `0x100000000`（`equal=true` ×4）。
2. 一次失败的消融及其根因：用造字符串对象取 heapBase 时，堆里多占 0x20 使 `_newEmpty` 返回对象的
   内部指针由 `4902c802` 变成 `6902c802`，cid / ToString / max 全对、只有被污染的指针字段不一致。
   这是**手段的副作用**，不是 null_ 去不掉；改用零分配 reserve 后 raw 恢复逐字节一致。
3. 代码级删除依赖：`heapBase()` 默认改走 reserve（旧哨兵路径退为 `FAEE_ABLATION=usesentinel`
   对照，仍通过）；`VmOffsets.sentinels` 变可选字段；生成器 `null_` 降为 optional。
4. 硬验收 `U11NoNullSentinelProfileTest`：从已提交 profile **删掉整个 `sentinels` 对象**，
   用这份无 null_ profile 跑通关卡 A + `_newEmpty` + `max`，与真机 oracle 逐字段一致，
   并断言 heapBase 来源为 `8GiB reserve`。
5. N6 跨版本复核：修正 `find_version_cmp()` 为 `ldr wN,[x0]` + `cmp wN,#imm` 寄存器配对后，
   剥离 SO 上 3.6.2 读 `cmp #8`、3.11.5 读 `cmp #9`，两版本均 6/6（params_version /
   initialized_ / vm_isolate_ / 两个 FLAG / emutls）。

**对「解决什么 → 必定能做什么」的修正**：

- 旧结论「解决 Q1 → 无符号接入闭环」现在更强：**Q1 不需要解决**，无符号接入清单里
  又少一项（N1 已减 DLRT 函数地址）。剩余 `reverse_pc_lookup` 只影响调试时 PC→函数名映射，
  不阻塞执行。
- 真机 C 探针 `faee_host.c` 仍用 `NULL_SENTINEL` 13 处，但那是**一次性 oracle 采集**，
  运行期 0 真机依赖，与脱机终极目标不冲突。
- **Q3' 也已闭环**：在已初始化的 Unidbg VM 内绕过 `Dart_Invoke` 的入口资格检查，
  `Q3LiveAotEntryTraceTest` 录到真实 AOT 入口与现场（358 条指令，入口 `0x13b83c5c`，
  ret `0x13b83d94`，LR `0x1286b4cc`）；`Q3LiveDirectEntryTest` 从该入口直接 `emu_start`，
  全程 0 次 `Dart_*` API 调用，CodeHook 在 AOT 自身 `ret` 前精确停靠，无未映射访问，
  X0=`0x10000000e` 等于运行期 reserve 推出的 `heapBase + Smi(7)<<1`。真机 dump 不是必需前提。
  关键工程细节：`emu_start` 的 `until` 只在翻译块边界检查，必须用 CodeHook 停在 AOT `ret`
  之前，否则越界进入 Dart API 尾段并因 `x20=0` 写 `0x28` 崩溃。
  该能力已固化为 `vm/AotDirectEntryExecutor`（主代码），`Q3DirectMultiFunctionTest`
  在同一活 VM 验证 `max(3,7)`、`max(10,2)`、`_newEmpty` 三条调用全部 0 次 Dart API、
  0 次未映射访问、停在录制 ret；证明同一执行器跨参数/返回类型可复用，而非一次性技巧。
  `Q3CrossVersionDirectTest` 进一步在 billd 3.10.8（params v9）上用 `identityHashCode(3)`
  直接回放 125 条指令、0 fault、X0 与正常调用严格一致，证明执行器跨 Dart 版本可用
  （billd 的 `max` 是 double 签名且无 `Dart_NewDouble`，未跨版本通过，如实记录）。
  `Q3DirectDebugTest` 验证脱离 Dart API 的 AOT 现场上 `FaeeDebugger` 断点命中、
  寄存器现场可读、单步前进 4 字节——"独立模拟执行 + 动态调试"在 Q3 现场闭环。
  **复杂业务函数也已突破**：`Q3BusinessFunctionTest` 把 localsend `_parseEntry(String)`
  （堆分配 / 多 basic block / RegExp 解释执行）脱离 Dart API 直接回放，
  9 组真机 truth 输入全过，返回 ChangelogEntry 经 `decodeChangelogEntryAt()` 解码后
  category/breaking/text/scopes 逐字段对齐真机。此前"Q3 仅限单次进入 AOT 的叶子函数"
  的边界被推翻；新增解码方法按 tagged 指针工作、不经 handle/Dart API。
  参数方面：`Q3ArgRewriteTest` 验证录一次现场仅换 r2/r15 即可驱动不同结果；
  `Q3ParamConstructTest` 更进一步——dump 出 boxed-int 对象布局（`[raw+16]` 高 32 位 = Smi(a)、
  `[raw+24]` = Smi(b)），只录一次基线现场、之后 0 次 Dart API 直接改 payload，
  4/4 组参数对齐（给定参数值 → 直接执行）。
  `Q3StringParamConstructTest` 进一步闭合复杂业务函数的 String 参数：dump OneByteString 布局
  （`[data-16]`=对象头、`[data-8]`=length Smi、`[data+0]`=ASCII data），只录一次最长输入现场、
  0 次 Dart API 直接改 data+length 构造 9 组真机输入（10~31 字符）全对齐。
  复杂业务函数的两类参数（Smi + String）至此均完全脱机参数化。

**边界不变**：Q3' 已在 eBay 3.6.2（叶子）、billd 3.10.8（叶子）、localsend 3.11.5
（复杂业务函数 9/9）三类目标上验证，Smi（4/4）与 String（9/9）参数均可从零构造；
但不推广到任意 App 的任意复杂函数、JIT、对象类型参数从零构造（需手写分配布局、有堆污染风险）、
UTF-16/TwoByteString、目标长于基线、stripped SO 符号恢复（闲鱼关卡 A 仍未通过）；
运行期 `clean=false`（12 笔补环境），目标 1 不宣称完成。详见 `实验记录.md` §Q1 与 §Q3 第八～十一节。
