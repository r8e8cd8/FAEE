# U11 关卡 A 根因档案：Unidbg 0.9.9 无法表达 Dart 的 8GB 堆保留 mmap

> **这是一份关键结论档案，不是实验流水账。**
> 它用实测证据钉死了「在 Unidbg 内独立重建完整 Dart VM」这条路在当前版本下的天花板。
> 任何考虑重开 U11 / 换 App 重试 / 换设备重试的人，请先读完本文件。

- 记录日期：2026-12-05
- 结论等级：**结构性阻塞（structural blocker）**，非配置错误、非漏采集、非设备相关
- 关联实验：U11（`docs/U11_VM_MODE.md`）、E38（`docs/POSITIONING.md` 第八节）
- 可复现测试：`faee-unidbg/src/test/java/com/faee/unidbg/test/DartVmRuntimeTest.java#testGateA`

---

## 0. 一句话结论

Dart VM 在初始化时调用 `mmap(NULL, 0x1fffff000, PROT_NONE, …)` 保留 **8GiB−4KiB** 的压缩指针堆地址空间；
Unidbg 0.9.9 的 `Memory.mmap2` 用 **32 位 int** 表示 length，无法表达 ≥4GiB，
length 被截断后向后端传入 `size=0`，触发 `UC_ERR_ARG`，`Dart_Initialize` 返回 -1（非 NULL）。
**因此关卡 A 在 Unidbg 0.9.9 上不可达，与样本、设备、配置均无关。**

---

## 1. 为什么这个结论关键

| 如果误判为… | 会导致的浪费 |
|---|---|
| 「dump 漏了 / 快照不对」 | 反复换设备、反复重 dump 真实对象池和 dispatch，永远修不好 |
| 「flags 没补对」 | 反复试 `initialized_` / `precompiled_mode` / `interpret_irregexp` 组合 |
| 「参数结构体版本不对」 | 反复改 `Dart_InitializeParams.version` 和字段布局 |
| 「换个 App 就行」 | 8GB 保留是 Dart VM 自身行为，与 App 无关，换 App 必然复现 |
| 「Unidbg 升级个小版本就好」 | 需要的是 `mmap2` length 从 int 改成 long 的 API 级变更，不是补丁版本 |

这份档案的价值在于：**用一手证据把上面五种误判全部排除**，避免后续重复投入。

---

## 2. 证据链（四层，逐层收敛）

### 2.1 第一层：SVC 轨迹（运行时实测）

在 `Dart_Initialize` 调用期间挂 `InterruptHook`，只读打印 x8/x0..x3，不改变执行语义：

```
SVC#10 nr=222 x0=0x0 x1=0x1fffff000 x2=0x0 x3=0x4022 pc=0x4022 lr=0x0
```

解码：

| 寄存器 | 值 | 含义 |
|---|---|---|
| x8 | 222 | ARM64 `mmap` syscall 号 |
| x0 | 0x0 | addr = NULL，让内核选地址 |
| x1 | **0x1fffff000** | **length = 8,589,930,496 字节 = 8GiB − 4KiB** |
| x2 | 0x0 | prot = PROT_NONE |
| x3 | 0x4022 | MAP_PRIVATE \| MAP_ANONYMOUS \| MAP_NORESERVE 类标志 |

`0x1fffff000 == 8 * 1024**3 - 4096` 已用脚本精确验证。
这是 Dart `VirtualMemory::Reserve` 为压缩指针（compressed pointers）堆保留的连续地址空间：
先占住 8GB 的 PROT_NONE 区间，后续再按需 mprotect 子区间。这是 Dart VM 的标准启动行为。

### 2.2 第二层：异常与返回值（执行结果）

```
BackendException: mem_map address=0x12c83000, size=0, perms=0x0
  at com.github.unidbg.linux.AndroidElfLoader.mmap2(AndroidElfLoader.java:794)
  at com.github.unidbg.linux.ARM64SyscallHandler.mmap(ARM64SyscallHandler.java:1342)
```

- 后端收到的 `size=0`，但 SVC 轨迹明确显示请求的是 `0x1fffff000`。
- `callFunction` 把异常吞成返回值 `0xffffffffffffffff`（-1），所以从外层只能看到 `Dart_Initialize` 返回 -1，
  必须靠 SVC hook 才能看到真实卡点。这正是「没有伪造通过」的技术保障。

### 2.3 第三层：Unidbg 字节码反编译（根因定位）

对 `D:/repository/com/github/zhkl0228/unidbg-android/0.9.9/unidbg-android-0.9.9.jar`
里的 `com.github.unidbg.linux.ARM64SyscallHandler.mmap` 做 `javap -c -p`，得到一手字节码：

```
 0: aload_1
 1: sipush 199                       # UC_ARM64_REG_X0 = 199
 4: reg_read(I)
 9: Number.longValue()               # x0 (addr) 用 64 位读取 ✅
12: lstore_3

13: aload_1
14: sipush 200                       # UC_ARM64_REG_X1 = 200
17: reg_read(I)
22: Number.intValue()                # x1 (length) 用 32 位读取 ❌ 根因
25: istore_5

27-39:  x2 (prot)    -> intValue  -> istore_6
41-53:  x3 (flags)   -> intValue  -> istore_7
55-67:  x4 (fd)      -> intValue  -> istore_8
69-81:  x5 (offset)  -> intValue  -> istore_9
```

关键对比：**同一个 handler 里，addr 用 `longValue()`，length 却用 `intValue()`**。
`0x1fffff000` 截断为 32 位有符号 int 后是 `-4096`（0xFFFFF000 作为 int 为负），
后续对齐/映射路径把它处理成 `size=0`，交给 Unicorn 后端即 `UC_ERR_ARG`。

handler 末尾的调用（偏移 298-320）证明截断后的 `istore_5` 直接传进 `mmap2`：

```
298: getMemory()
304: lload_3        # addr (long)
305: iload 5        # length (int, 已截断)  ❌
307: iload 6        # prot
309: iload 7        # flags
311: iload 8        # fd
313: iload 9        # offset
315: invokeinterface Memory.mmap2:(JIIIII)J
```

### 2.4 第四层：API 签名（能力上限，无法在调用侧绕过）

```
$ javap -classpath <cp> com.github.unidbg.memory.Memory
  public abstract long mmap2(long, int, int, int, int, int);
                              ^^^^ length 是 int
```

`Memory.mmap2` 的第二个参数就是 `int length`。这意味着：
即使子类化 `AndroidARM64Emulator`、覆写 `createSyscallHandler`、自己读 64 位 length，
**调用链末端仍必须经过这个 int 参数的 API**。要真正支持 8GB mmap，必须修改 Unidbg 本身
（把 `mmap2` length 改成 `long`，并同步 `AndroidElfLoader` 等实现），不是 FAEE 侧能补的环境。

---

## 3. 排除项（明确排除的误判）

| 误判 | 排除依据 |
|---|---|
| 配置错误 | sha256 校验通过、`Dart_Initialize` 32 字节机器码指纹一致（`fd7bbaa9…5bd03bd5`）、flags 已按蓝本补 |
| 漏 dump | U11 路线不依赖真机 dump，SO 由 Unidbg 原生 loader 加载 |
| 设备相关 | 全程无设备参与，`mvn -o test` 纯离线复现 |
| App 相关 | 8GB 保留来自 Dart VM 自身，LocalSend 3.11.5 上复现；换 App 同样会触发 |
| 参数结构体版本错误 | 卡点在 `Dart_Initialize` 内部第一条 mmap 之前，尚未消费 params 内容 |
| 可通过关 flag 规避 | `precompiled_mode=1` 已按真机蓝本设置；压缩指针堆保留发生在 flag 消费之前 |

---

## 4. 工具化落地（防止未来误判）

实测卡点已固化为代码，不是仅存在于文档里的口述结论：

- `DartVmRuntime.GateAResult.blocker` 枚举值 `LARGE_MMAP_UNSUPPORTED`
- 判定条件：`lastMmapLen >= 0x100000000`（由 SVC hook 实测的 x1 值驱动）
- 账本：`EnvLedger` 5 笔补环境，`clean=false`、`含非预期=true`
- 测试断言：`DartVmRuntimeTest.testGateA` 打印真实卡点，不把失败伪装成通过

实测输出（可复现）：

```
关卡A passed=false returned=true blocker=LARGE_MMAP_UNSUPPORTED
  svc=10 mmapLen=0x1fffff000 errorPtr=0xffffffffffffffff
SVC#10 nr=222 x0=0x0 x1=0x1fffff000 x2=0x0 x3=0x4022
Tests run: 2, Failures: 0, Errors: 0
```

注意：`Tests run: 2, Failures: 0` 表示**测试正确捕获并断言了失败**，不是关卡 A 通过了。

---

## 5. 影响范围与不变边界

**被封的路**：
- 在 Unidbg 0.9.9 内独立初始化完整 Dart VM（`Dart_Initialize` 都过不去）
- 由此衍生的「VM 自生成运行期状态 → 长函数离线全跑」愿景

**不受影响的路**：
- 快照路线（`snapshot/` 包、Unicorn 侧）零改动，Maven 34/34 全绿
- 真机 oracle（`e9invoke`/`e20hash`）+ 静态机器码判定具体加密方式
- E38 的迭代调试策略：真机断点 → 离线重放 → 回真机再抓
- U9 零参数叶子 truth 4/4、加密还原 40/40、黑盒还原 40/40

**E38 边界不变**，并新增 U11 边界：完整 VM 自初始化当前不可行。

---

## 6. 什么条件下可以重开这个结论

只有满足以下**任一**条件，才应重新评估 U11（否则视为重复踩坑）：

1. Unidbg 的 `Memory.mmap2` length 参数从 `int` 改为 `long`，且 `AndroidElfLoader` 同步支持 ≥4GiB 映射；
2. 换用另一个模拟器后端，其 mmap API 原生支持 64 位 length；
3. 证明存在 Dart flag / 编译选项能关闭 8GB 压缩指针堆保留，且不改变目标函数语义
   （注意：`precompiled_mode=1` 已在真机蓝本中设置，不能作为新方案）。

在条件 1/2 满足前，子类化 `createSyscallHandler` 把 8GB 拆段属于**高风险补环境**：
即使绕过 mmap，后面还有 TLS（`__emutls`）、线程（GC 后台线程）、信号（safepoint）
三道更深的墙，且按方案纪律，带补环境的结果永远不标 clean。

---

## 7. 复现命令

```bash
# 关卡 A 实测（纯离线，无需设备）
cd faee-unidbg && mvn -o test -Dtest=DartVmRuntimeTest

# 一手字节码复核（需要本地 Maven 依赖，classpath 见 analysis/cp.txt）
CP=$(cat ../../analysis/cp.txt)
javap -classpath "$CP" com.github.unidbg.memory.Memory | grep mmap2
javap -classpath "$CP" -c -p com.github.unidbg.linux.ARM64SyscallHandler | grep -A340 'private long mmap'
```

期望看到：`mmap2(long, int, ...)`、`x1 -> Number.intValue()`、`blocker=LARGE_MMAP_UNSUPPORTED`。

---

## 8. 相关文件索引

- `docs/U11_VM_MODE.md` — U11 完整实验报告（阶段 0/1、账本、边界）
- `docs/POSITIONING.md` 第十一节 — 项目定位中的 U11 边界声明
- `docs/UNIDBG_ROADMAP.md` — 路线图 U11 条目
- `实验记录.md` — U11 实验流水
- `faee-unidbg/src/main/java/com/faee/unidbg/vm/DartVmRuntime.java` — 卡点分类实现
- `faee-unidbg/src/test/java/com/faee/unidbg/test/DartVmRuntimeTest.java` — 关卡 A 测试
- `flutter-aot-inspector/profiles/{billd,localsend}-arm64.vm.json` — 阶段 0 偏移产物

---

## 9. 2026-12-05 重开实测更新：条件 2 已满足，第一堵墙已破

本节不推翻上面 0–8 节的一手证据链（它们解释原始卡点，仍然成立），只更新"可重开条件"的状态。

- **条件 2 已满足**：`Backend.mem_map(long, long, int)` 和 Unicorn `uc_mem_map` 的 size 本来就是 64 位；
  截断只在 Unidbg `Memory.mmap2(JIIIII)` 抽象层。§6 担心的"拆段高风险"被更干净的方案替代：
  不拆段，直接在 syscall 层 override `handleSyscall`，把单次 8GiB 映射交给后端原生 API。
- **条件 1 仍未满足**：0.9.10-SNAPSHOT 的 `Memory.mmap2` 仍是 int，但已不需要。
- **实测结果**：
  - 8GiB `PROT_NONE` 映射成功（可用基址 `0x100000000`，见 `U11MmapBaseTest`）；
  - `Dart_Initialize` 的 SVC 轨迹 11 → 28 条，返回值 -1 → 0x1；
  - SVC#28 = `exit_group(1)`：Dart 初始化后段主动退出，撞上 §6 预警的更深墙（TLS / 线程 / 信号）。
- **新 blocker**：`LARGE_MMAP_HANDLED_DEEPER_BLOCKER`，与原始 `LARGE_MMAP_UNSUPPORTED` 区分，
  不再把已处理的 mmap 误报为卡点。
- **结论不变**：关卡 A 仍未通过（Dart_Initialize 未返回 NULL）；
  "Unidbg 内完全脱离真机初始化 Dart VM"仍不可行；本轮只拆掉第一堵墙，不宣称通关。
- 补环境纪律：拦截进 `EnvLedger`（SYSCALL / large_mmap_64bit，非白名单），结果不标 clean。
  代码见 `LargeMmapSyscallHandler` / `FaeeAndroid64Emulator`；测试 `U11LargeMmapTest` / `U11MmapBaseTest`；
  Maven 39/39。

---

## 10. 2026-12-05 关卡 A 真实通过：第二堵墙的根因是 X0 写错寄存器

§9 把 FATAL 定位到 `Failed to reserve region for compressed heap`，并列出两个假设。
用 `dart::GenericMapAligned`（LocalSend `0x978fb8`）反汇编逐条核对后，**根因已确认**：

- `LargeMmapSyscallHandler` 原代码用 `backend.reg_write(0, base)` 写 mmap 返回值。
  Unicorn ARM64 常量：`UC_ARM64_REG_INVALID=0`、`UC_ARM64_REG_X0=199`——写 0 根本没改 X0。
- Dart 因此读到 mmap 返回 `base=0`（入参 addr 的残留），
  `aligned_base = RoundUp(0, 4GiB) = 0`，`VirtualMemory::Init` 判定 compressed heap 为 NULL，
  打印 `errno=0 (Success)` 的 FATAL。§9 中"munmap 释放了 heap 本体"的假设**不成立**；
  SVC 日志里的 `x0` 是 handler 执行后的返回值，不是入参，不能再按入参解读。

修正 `Arm64Regs.writeX(backend, 0, base)` 后，又暴露并补掉两个具体依赖，关卡 A 才真正通过：

| # | 卡点 | 证据 | 修正 |
|---|---|---|---|
| 1 | mmap/munmap/prctl 返回值写无效寄存器 0 | SVC#10 x0 从 0 变成 0x100000000；FATAL 消失 | 统一写 `UC_ARM64_REG_X0` |
| 2 | Unidbg 0.9.9 的 `prctl`(nr=167) 缺 `PR_GET_NAME(16)` option（nr 本身已实现） | `UnsupportedOperationException: option=16`，停在 svc=13 | 补 PR_GET_NAME，写 16 字节线程名，返回 0 |
| 3 | 保留区内 `MAP_FIXED mmap` 被默认路径当作新映射 | `mem_map address=0x100000000, size=524288, perms=0x3` 失败，svc=36 | 等价改为 `mem_protect` |

**最终实测**：`Dart_Initialize` 返回 `0x0`，`passed=true`、`blocker=NONE`、svc=52、
write/writev 捕获 0 条；补环境账本 7 笔、`clean=false`。
Maven 42/42。回归测试 `U11LargeMmapTest#testGateAPassedWithLedger` 强制断言真实 NULL 与账本存在。

本档案 §0 的"关卡 A 在 Unidbg 0.9.9 上不可达"结论**已被 §9 + 本节的工程绕行更新**：
原始 API 上限仍成立，但通过 syscall 层拦截可以绕过；不要再按旧结论停止探索。
仍需诚实边界：这是补环境通过的 VM 初始化；后续 `U11FunctionInvokeTest#testLeafTruthMatrix`
已把零参数 AOT 叶子做到独立 VM truth 4/4（见 `POSITIONING.md` §14），但自定义参数与 JIT 仍未通。

### 10.1 Unidbg `prctl` option 缺口清单（0.9.9）

先纠正一处口径：**Unidbg 0.9.9 已实现 `prctl`(nr=167)**，不是整个 syscall 缺失。
其 `prctl` 字节码 `lookupswitch` 只支持 5 个 option：

| 支持状态 | option | 值 | 备注 |
|---|---|---|---|
| 0.9.9 已支持 | `PR_SET_NAME` | 15 | 读 x1 字符串，返回 0 |
| 0.9.9 已支持 | `PR_SET_NO_NEW_PRIVS` | 38 | 只返回 0，不保存状态 |
| 0.9.9 已支持 | `PR_SET_THP_DISABLE` | 41 | 返回 0 |
| 0.9.9 已支持 | `PR_SET_VMA` (Bionic) | `0x53564d41` | 读 x2/x3/x4 并忽略，返回 0 |
| 0.9.9 已支持 | `PR_SET_PTRACER` | `0x59616d61` | 返回 0 |
| 0.9.10 新增 | `PR_GET_DUMPABLE` | 3 | 返回内部 `dumpable` |
| 0.9.10 新增 | `PR_SET_DUMPABLE` | 4 | 保存内部状态 |
| 0.9.10 新增 | `PR_GET_NO_NEW_PRIVS` | 39 | 返回内部 `noNewPrivs` |

**0.9.9 缺失、且 Dart 实际触发的只有**：`PR_GET_NAME(16)`——已由我们补上（写 16 字节线程名，返回 0）。

**0.9.9 与 0.9.10 均缺失**（`default → UnsupportedOperationException("option=" + n)`）的主要 `PR_*`：

| 范围 | 缺失 option（值） |
|---|---|
| 基础 | `PR_SET_PDEATHSIG(1)`, `PR_GET_PDEATHSIG(2)`, `PR_GET_UNALIGN(5)`, `PR_SET_UNALIGN(6)`, `PR_GET_KEEPCAPS(7)`, `PR_SET_KEEPCAPS(8)`, `PR_GET_FPEMU(9)`, `PR_SET_FPEMU(10)`, `PR_GET_FPEXC(11)`, `PR_SET_FPEXC(12)`, `PR_GET_TIMING(13)`, `PR_SET_TIMING(14)`, **`PR_GET_NAME(16)`** |
| 内存/能力 | `PR_GET_ENDIAN(19)`, `PR_SET_ENDIAN(20)`, `PR_GET_SECCOMP(21)`, `PR_SET_SECCOMP(22)`, `PR_CAPBSET_READ(23)`, `PR_CAPBSET_DROP(24)`, `PR_GET_TSC(25)`, `PR_SET_TSC(26)`, `PR_GET_SECUREBITS(27)`, `PR_SET_SECUREBITS(28)`, `PR_SET_TIMERSLACK(29)`, `PR_GET_TIMERSLACK(30)`, `PR_TASK_PERF_EVENTS_DISABLE(31)`, `PR_TASK_PERF_EVENTS_ENABLE(32)`, `PR_MCE_KILL(33)`, `PR_MCE_KILL_GET(34)`, `PR_SET_MM(35)`, `PR_SET_CHILD_SUBREAPER(36)`, `PR_GET_CHILD_SUBREAPER(37)` |
| 线程/架构 | `PR_GET_TID_ADDRESS(40)`, `PR_GET_THP_DISABLE(42)`, `PR_MPX_ENABLE_MANAGEMENT(43)`, `PR_MPX_DISABLE_MANAGEMENT(44)`, `PR_SET_FP_MODE(45)`, `PR_GET_FP_MODE(46)`, `PR_CAP_AMBIENT(47)`, `PR_SVE_SET_VL(50)`, `PR_SVE_GET_VL(51)`, `PR_GET_SPECULATION_CTRL(52)`, `PR_SET_SPECULATION_CTRL(53)`, `PR_PAC_RESET_KEYS(54)`, `PR_SET_TAGGED_ADDR_CTRL(55)`, `PR_GET_TAGGED_ADDR_CTRL(56)`, `PR_SET_IO_FLUSHER(57)`, `PR_GET_IO_FLUSHER(58)`, `PR_SET_SYSCALL_USER_DISPATCH(59)`, `PR_PAC_SET_ENABLED_KEYS(60)`, `PR_PAC_GET_ENABLED_KEYS(61)`, `PR_SCHED_CORE(62)`, `PR_SME_SET_VL(63)`, `PR_SME_GET_VL(64)`, `PR_SET_MDWE(65)`, `PR_GET_MDWE(66)`, `PR_GET_AUXV(0x41555856)`, `PR_SET_MEMORY_MERGE(67)`, `PR_GET_MEMORY_MERGE(68)`, `PR_RISCV_V_SET_CONTROL(69)`, `PR_RISCV_V_GET_CONTROL(70)`, `PR_RISCV_SET_ICACHE_FLUSH_CTX(71)`, `PR_PPC_GET_DEXCR(72)`, `PR_PPC_SET_DEXCR(73)`, `PR_GET_SHADOW_STACK_STATUS(74)`, `PR_SET_SHADOW_STACK_STATUS(75)`, `PR_LOCK_SHADOW_STACK_STATUS(76)`, `PR_TIMER_CREATE_RESTORE_IDS(77)`, `PR_FUTEX_HASH(78)`, `PR_RSEQ_SLICE_EXTENSION(79)`, `PR_GET_CFI(80)`, `PR_SET_CFI(81)` |

纪律：只补**实际被 Dart 触发**的 option（当前仅 16）；其他 option 保持交回默认 handler 真实报错。
不要为了"消灭异常"而 blanket 返回 0——那会制造无痕补环境，违反 `EnvLedger` 纪律。
