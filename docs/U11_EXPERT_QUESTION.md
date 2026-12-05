# U11 卡点专家求助文档 / Expert consultation brief

> 用途：把 U11 第二堵墙的完整证据链交给 Dart VM 内核或模拟器补环境专家，让对方无需从零复现即可判断。
> 生成：2026-12-05。所有数据来自真实运行，非推断；推断部分明确标注。

---

## 0. 一句话问题 / TL;DR

在 Unidbg + Unicorn 中独立初始化 Dart VM（不启动 App、不用真机快照），
`Dart_Initialize` 走到**第 28 个 syscall 时主动调用 `exit_group(1)` 退出**。
mmap 那堵墙（8GiB 堆保留）已用 syscall 层拦截解决，**当前卡点定位到信号/safepoint 相关调用序列之后**。

问：这个 `exit_group(1)` 最可能对应 Dart 初始化路径中的哪一步失败？如何精确定位触发点？

---

## 1. 背景 / Background

**中文**：FAEE 是一个 Flutter/Dart AOT 独立执行与动态调试框架。目标是把 Dart AOT 函数从"只能静态分析"推进到"脱离原 App 独立执行 + 断点调试"。目前主路线是"真机断点现场 dump → Unicorn 离线恢复"，但这条路线受限于 Dart JIT 运行期代码（一次快照盖不住）。因此尝试第三条路：像 Unidbg 补环境那样，**在模拟器内独立初始化 Dart VM**，蓝本是项目里已有的 `faee_host.c`——它在真机上不依赖 App 进程即可初始化 VM 并调用私有函数（已成功）。

**EN**: FAEE is an independent execution and dynamic debugging framework for Flutter/Dart AOT. The main route dumps a real-device breakpoint snapshot and replays it in Unicorn, but Dart's runtime-generated JIT code defeats single-snapshot replay. We are trying a third route: **initialize the Dart VM entirely inside the emulator** (Unidbg + Unicorn), following a working native blueprint `faee_host.c` that initializes the VM on-device without the App process.

---

## 2. 精确环境 / Exact environment

| 项 | 值 |
|---|---|
| Dart 版本 | 3.6.2（当前 U11 测试基线是 3.11.5 / LocalSend 1.19.0） |
| Flutter engine revision | `82bd5b7209295a5b7ff8cae0df96e7870171e3a5`（3.6.2）/ 3.11.5 基线另有 profile |
| ABI / OS | arm64-v8a / Android 13 目标 |
| 模拟器 | Unidbg 0.9.9 + Unicorn 1.0.15（后端 `Backend.mem_map(long,long,int)` 原生 64 位） |
| 目标函数 | `Dart_Initialize`（从 `libflutter.so` 导入，指纹校验通过） |
| Dart_Initialize 地址 | `0x12a1a72c`（本轮加载基址下） |
| libflutter.so | base `0x12000000`, size `0xb00000`, sha256 `0c56c4a4…dceafdce` ✓ |
| libapp.so | base `0x12e80000`, size `0xe30000`, sha256 `294d24fc…cdb78` ✓ |
| params | `version=9`, `vmData=0x12e80340`, `vmInstr=0x13520000`, `entropy=0x12c82100` |
| 关键 flag | `Flags::initialized_ @0x12af70ec = 1`, `FLAG_precompiled_mode @0x12af10b8 = 1` |
| RWX 页 | `0x12c82000`（params + entropy stub） |

---

## 3. 已完成的关键工作：mmap 墙已破 / What is already solved

**原始卡点**：`Dart_Initialize` 内部发出 `mmap(addr=0, len=0x1fffff000 ≈ 8GiB, prot=PROT_NONE)`，
这是 Dart 压缩指针堆的连续地址空间保留。Unidbg 0.9.9 的 `ARM64SyscallHandler.mmap`
把 x1(length) 用 `Number.intValue()` 截成 32 位（`0x1fffff000 → -4096`），
传给 `Memory.mmap2(JIIIII)` 的 int length 后触发 `UC_ERR_ARG`。

**已解决**：子类化 `ARM64SyscallHandler`，override `handleSyscall`：
- `nr=222 (mmap)` 且 length ≥ 4GiB → 用 `backend.mem_map(long,long,int)` 64 位原生映射，写回 x0，返回 true 消费；
- `nr=215 (munmap)` 且 length ≥ 2GiB → 用 `backend.mem_unmap(long,long)` 同理；
- 实测可用基址 `0x100000000`（`0x80000000`/`0x200000000` 会失败）。

**结果**：SVC 轨迹从 11 条推进到 28 条，`Dart_Initialize` 返回值从 `-1` 变成 `0x1`。
**所以问题不在 mmap，请不要从 mmap 开始分析。**

---

## 4. 当前卡点：完整 SVC 轨迹 / The blocker — full SVC trace

`Dart_Initialize` 执行期间共 28 个 syscall。下表 syscall 名称由 Unidbg 0.9.9
`ARM64SyscallHandler` 的 tableswitch 字节码**逐个精确解析**（不是按标准 Linux ARM64 号猜测）：

| # | nr | handler | x0 | x1 | 备注 |
|---|---|---|---|---|---|
| 1 | 56 | openat | `0xfffffffffffffffe` (AT_FDCWD) | `0x12e15d00` | 读文件 |
| 2 | 56 | openat | `0x3` | `0x12e15d00` | |
| 3 | 63 | read | `0x18` | `0xe4ffefb0` | |
| 4 | 62 | lseek | `0x18` | `0x18` | |
| 5 | 63 | read | `0x7638` | `0x12e6d000` | |
| 6 | 62 | lseek | `0x286ab` | `0x286ab` | |
| 7 | 63 | read | `0xa1f8` | `0x12e5d000` | |
| 8 | 57 | close | `0x0` | `0x12e5d000` | |
| 9 | 113 | clock_gettime | `0x0` | `0xe4fff1c0` | |
| **10** | **222** | **mmap** | `0x0` | `0x1fffff000` | **8GiB 堆保留，已拦截成功** |
| **11** | **215** | **munmap** | `0x100000000` | `0xfffff000` | 收缩保留区，已拦截 |
| 12 | 64 | write | `0x8c` | `0xe4ffd918` | |
| 13 | 56 | openat | `0xfffffffffffffffe` | `0x12c67180` | |
| 14 | 198 | (未解析) | `0x3` | `0x80002` | |
| 15 | 25 | fcntl | `0x0` | `0x4` | |
| 16 | 203 | (未解析) | `0x0` | `0xe4ffd788` | |
| 17 | 174 | bind | `0x0` | `0x50` | |
| 18 | 172 | getpid | `0x122c` | `0xe4fffc00` | |
| 19 | 113 | clock_gettime | `0x0` | `0xe4ffd7f0` | |
| 20 | 66 | writev | `0x9e` | `0xe4ffd710` | |
| **21** | **135** | **sigprocmask** | `0x0` | `0xe4ffef20` | **信号屏蔽** |
| 22 | 172 | getpid | `0x122c` | `0xe4fffc00` | |
| **23** | **131** | **tgkill** | `0x0` | `0x122c` (pid) | **向自身发信号（safepoint?）** |
| 24 | 134 | sigaction | `0x0` | `0xe4ffeef0` | **安装信号 handler** |
| **25** | **135** | **sigprocmask** | `0x0` | `0xe4ffef20` | |
| 26 | 172 | getpid | `0x122c` | `0xe4fffc00` | |
| **27** | **131** | **tgkill** | `0x0` | `0x122c` (pid) | |
| **28** | **94** | **exit_group** | **`0x1`** | `0x122c` | **Dart 主动 `exit(1)`** |

**关键观察**：
1. SVC#21–27 是一组 `sigprocmask → tgkill → sigaction → sigprocmask → tgkill` 序列，
   出现在 `exit_group(1)` **之前紧邻位置**。这与 Dart 的 **safepoint 信号机制**
   （用 `SIGUSR1`/`SIGUSR2` + `tgkill` 实现线程暂停与栈展开）高度吻合。
2. 序列中**没有 `clone`/`bionic_clone`**——说明 Dart 还没走到创建 GC 后台线程那一步，
   "线程墙"可以暂时排除。
3. `Dart_Initialize` 返回 `0x1`（非空=错误串指针），但 `errorPtr=0x1` 不是有效内存地址，
   读错误串失败——这更像是一个 errno/小整数被当成返回指针，而不是 Dart 返回了正常错误串。
4. Unidbg 的 `exit_group` handler 只做 `emu_stop()`，不真的退出进程；
   所以 `exit_group(1)` 是 **Dart 自己判断 fatal 后的主动调用**，不是模拟器异常。

---

## 5. 补环境账本 / Env ledger（不标 clean）

```
[MEMORY_PATCH]  init_array | libflutter init_array 由 Unidbg 加载器执行 | 已知
[FLAG]          Flags::initialized_ 0x12af70ec: 0->1 | 已知
[FLAG]          FLAG_precompiled_mode 0x12af10b8: 0->1 | 已知
[MEMORY_MAP]    params+entropy RWX 页 0x12c82000 size=0x200 | 非预期
[SYMBOL_STUB]   entropy_source: mov w0,#1; ret @0x12c82100 | 非预期
[SYSCALL]       large_mmap_64bit nr=222 len=0x1fffff000 → mem_map 0x100000000 | 非预期
```

---

## 6. 具体问题 / Questions（请按编号回答）

**Q1（最重要）**：`sigprocmask → tgkill → sigaction` 紧接 `exit_group(1)` 的模式，
在 Dart 3.x 初始化路径里通常对应哪一段？是 `Thread::Init` 的 safepoint handler 安装、
`Isolate::Init` 的中断检查，还是 `Dart::InitVM` 的某个 FATAL 分支？

**Q2**：`exit_group(1)` 之前如何精确定位触发的 C++ 源码行？
- 有没有 Dart flag 能打开初始化阶段的 FATAL 日志（`FLAG_log_*` / `FATAL` 钩子）？
- 能否 hook `dart::ExitEmbedding`/`Platform::Exit`/`OSSymbols::Abort` 拿到调用栈？
- 符号包（官方 `symbols.zip`）里有没有对应的函数可下断点？

**Q3**：Unidbg 的 `sigaction`/`sigprocmask`/`tgkill` 是简化实现（只写寄存器返回 0/成功），
**没有真正的内核信号投递**。Dart 的 safepoint 依赖信号到达后 handler 执行——
在信号永不投递的模拟环境里，Dart 会不会因为"发了信号但没等到预期状态"而超时/abort？
如果是，正确的补法是什么（hook 信号 handler 直接调用？模拟 `tgkill` 同步执行 handler？）

**Q4**：有没有已知做法能在 Unicorn 里满足 Dart 的 safepoint 信号依赖？
（reFlutter / Blutter / 其他 AOT 模拟器 / Frida 的方案均可）

**Q5**：`Dart_Initialize` 返回 `0x1` 而不是有效错误串指针，
这符合哪种 Dart 错误返回约定？（`Dart_Initialize` 正常应返回 `const char* error`，
NULL=成功）

---

## 7. 复现命令 / Reproduce

```bash
cd faee-unidbg
mvn -o test -Dtest=U11LargeMmapTest#testGateAWithLargeMmap
# 输出含完整 SVC 轨迹、补环境账本、blocker 分类
# 当前结果：passed=false returned=true blocker=LARGE_MMAP_HANDLED_DEEPER_BLOCKER svc=28
```

关键代码：
- `faee-unidbg/src/main/java/com/faee/unidbg/emulator/LargeMmapSyscallHandler.java` — mmap/munmap 拦截
- `faee-unidbg/src/main/java/com/faee/unidbg/emulator/FaeeAndroid64Emulator.java` — handler 注入
- `faee-unidbg/src/main/java/com/faee/unidbg/vm/DartVmRuntime.java` — 关卡 A 判定 + SVC 轨迹记录
- `docs/U11_GATE_A_MMAP_ROOTCAUSE.md` — 一手字节码证据链
- `docs/POSITIONING.md` §11–§12 — 边界声明

---

## 8. 边界声明 / Honest boundaries

- 本轮**不宣称**关卡 A 通过；`Dart_Initialize` 未返回 NULL。
- 所有模拟侧补环境进 `EnvLedger`（非白名单），结果不标 clean。
- 测试只断言真实结果对象，不伪造绿灯。
- syscall 号已用 Unidbg 字节码逐个核实（nr=94→exit_group、nr=131→tgkill、nr=134→sigaction、nr=135→sigprocmask），nr=198/203 未解析，标注为"未解析"而非猜测。

---

## 9. 2026-12-05 追加：write/writev hook 已捕获真实 FATAL（重大更新）

按用户决定，先在 syscall 层 hook `write`/`writev`（`WriteTraceHook`，只读不改语义），
再用 iovec 64 位解析单测（`U11WriteTraceTest.testWritevIovecParsing`）验证捕获正确性，
然后跑关卡 A，捕获到 Dart 在 `exit_group(1)` 前打印的真实错误：

```
virtual_memory_posix.cc: 573: error:
Failed to reserve region for compressed heap: 0 (Success)
```

**这推翻了第 4 节的信号/safepoint 推断**（该推断基于 SVC#21–27 的 tgkill/sigaction 序列）：
信号序列只是 Dart 判定 fatal 后的 **abort 尾巴**（`tgkill(SIGABRT)` → `exit_group(1)`），
不是根因。真正的 CHECK 失败在 compressed heap 保留阶段。

### Dart 官方源码调用链（已核对）

`VirtualMemory::Init()`（virtual_memory_posix.cc:179）:
```c
compressed_heap_ = Reserve(kCompressedHeapSize, kCompressedHeapAlignment);
if (compressed_heap_ == nullptr) {
  FATAL("Failed to reserve region for compressed heap: %d (%s)", errno, ...);
}
```

`Reserve()`（line 446）→ `GenericMapAligned()`（line 91）→ `Map()`（line 57，调 mmap）。
`errno=0 (Success)` 说明 `Map()` 本身没失败，而是 `GenericMapAligned` 的裁剪逻辑或
`Reserve` 的返回检查让 `compressed_heap_` 保持 NULL。

### 参数反推（从 SVC 轨迹）

- SVC#10: `mmap(len=0x1fffff000 ≈ 8GiB-4K)` = `allocated_size = size + alignment - PageSize()`
- SVC#11: `munmap(0x100000000, 0xfffff000 ≈ 4GiB-4K)`
- 反推：`kCompressedHeapSize ≈ 4GiB`，`kCompressedHeapAlignment = 4GiB`
- 我的 mmap 拦截返回 base=`0x100000000`（4GiB 对齐，符合约束）

### 新的待验证假设

`munmap(0x100000000, 0xfffff000)` 释放的正是我 mmap 返回区的**前半段**。
对照 `GenericMapAligned`（line 102–107）:
```c
aligned_base = RoundUp(base, alignment);
Unmap(base, aligned_base);                    // 对齐前丢弃
Unmap(aligned_base + size, base + allocated_size);  // 对齐后丢弃
```
若 base 已对齐，第一个 Unmap 应为空；但轨迹显示 unmap 从 base 开始，
**怀疑我的 munmap 拦截把 Dart 需要的 compressed heap 本体释放了**，或
**Dart 读到的 mmap 返回值与我写回的 x0 不一致**。下一步做对照实验确认。

**边界不变**：关卡 A 仍未通过，不宣称独立 VM 初始化。本轮新增的是"根因从信号修正为
compressed heap reserve"这一精确结论，证据为真实捕获的 FATAL 字符串。

---

## 10. 2026-12-05 结案：不需要专家介入，根因是 X0 写错寄存器

后续用 `dart::GenericMapAligned`（`0x978fb8`）反汇编核对，§9 的两个待验证假设都被排除，
真正根因是我们自己的 handler 实现缺陷：

- `backend.reg_write(0, base)` 写的是 `UC_ARM64_REG_INVALID(0)`，不是 `UC_ARM64_REG_X0(199)`。
  Dart 一直把 mmap 入参 `addr=0` 当作返回地址，`aligned_base=0`，于是 FATAL
  `Failed to reserve region for compressed heap: 0 (Success)`。
- §9 中"munmap 释放 heap 本体"的推断不成立：SVC 日志记录的 x0 是 syscall handler 执行后的返回值，
  不是入参；`munmap` 的 x0=0 表示成功，不是"从 0 开始释放"。

修正 X0 后又补掉两个具体缺失，关卡 A 真实通过：

1. `prctl`(nr=167) 在 Unidbg 0.9.9 已实现，但仅支持 5 个 option；Dart 的 `PR_GET_NAME(16)` 不在其中，抛 `option=16`；
   已补 PR_GET_NAME（写 16 字节线程名，返回 0）。
2. 保留区内 `MAP_FIXED mmap`（`addr=0x100000000, len=0x80000, prot=3, flags=0x32`）
   被默认路径当成新映射而失败；已等价改成 `mem_protect`。

**最终结果**：`Dart_Initialize` 返回 NULL，`passed=true`、`blocker=NONE`、svc=52、
无 FATAL 输出；补环境 7 笔、`clean=false`；Maven 42/42。
本求助文档中 Q1–Q5 的信号/safepoint 推断全部作废——那只是 abort 尾巴，不是根因。
函数级独立执行已补：独立 VM 内零参数 AOT 叶子 truth 4/4（见 `POSITIONING.md` §14）；
仍需验证的是自定义参数与 JIT/运行期生成代码，不再是 VM 初始化。
