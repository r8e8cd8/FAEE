# U11 VM 模式：在 Unidbg 内重建 Dart VM（关卡 A 实测报告）

> **关键结论档案**：关卡 A 的根因（Unidbg 32 位 mmap vs Dart 8GB 堆保留）另有一份带一手字节码证据的
> 独立档案 [`U11_GATE_A_MMAP_ROOTCAUSE.md`](U11_GATE_A_MMAP_ROOTCAUSE.md)。
> 在考虑重开 U11 / 换 App / 换设备重试之前，请先读那份档案。

## 一句话目标

不依赖真机快照，在 Unidbg 里复刻 `host/faee_host/faee_host.c` 的独立 VM 初始化路径，
让长函数（`_parseEntry`、`main` body 等）的运行期状态在模拟器内产生，绕开 E38 快照边界。

## 状态（2026-12-05）

| 项 | 状态 |
|---|---|
| 阶段 0 偏移 JSON 化 | ✅ 完成：两份 `.vm.json` 与 `faee_probe_config.h` 同源 |
| 阶段 1 `VmOffsets` / `EnvLedger` / `DartVmRuntime` | ✅ 完成骨架，编译通过 |
| 关卡 A（Dart_Initialize 返回 NULL） | ❌ 未通过：**结构性障碍，实测定位到根因** |
| Java 回归 | ✅ 34/34（原 32 + 新 2），无回归 |

**结论：关卡 A 在 Unidbg 0.9.9 上不可达，根因是本项目的 `Memory.mmap2` length 为 32 位 int，
无法表达 Dart VM 启动时保留的 8GB 压缩指针堆空间。这不是漏采集或配置错误，是模拟器 API 的能力上限。**

## 做了什么

### 阶段 0：同源偏移 JSON

`unicorn_poc/native_probe/gen_probe_config.py --json` 新增同源 JSON 输出。与 C 头走同样的
`parse_nm/parse_dyn/rw_loads/code_bytes`，逐值一致。字段：

- 32 个 VM API 符号偏移、4 个 snapshot 符号
- flags：`initialized_` / `precompiled_mode` / `interpret_irregexp`
- `NULL_SENTINEL`、3 个 DLRT 槽、`VM/ISO_INSTR_SZ`、LSE flag、emutls、reverse_pc
- `sha256_expected`（来自同源 runtime profile）、`Dart_Initialize` 32 字节机器码指纹

产物：

- `flutter-aot-inspector/profiles/localsend-arm64.vm.json`
- `flutter-aot-inspector/profiles/billd-arm64.vm.json`

校验：LocalSend `Dart_Initialize=0xa1a72c`、Billd `=0x9eb23c`，与 C 头一致；sha256 与指纹齐备。

### 阶段 1：VM 运行时骨架

新包 `faee-unidbg/src/main/java/com/faee/unidbg/vm/`：

- `VmOffsets`：只读 `.vm.json`，对 libflutter/libapp 做 sha256 校验（来自同源 profile，缺失即跳过，不伪造）
- `EnvLedger`：补环境账本（FLAG / MEMORY_MAP / MEMORY_PATCH / SYMBOL_STUB / SYSCALL / TLS / CLOCK），
  带账本结果永不标 clean；区分「已知」与「非预期」
- `DartVmRuntime`：逐步复刻 `faee_host.c main` 到 `Dart_Initialize`

### 关卡 A 实测证据（不伪造）

执行链（`DartVmRuntimeTest.testGateA`，LocalSend 3.11.5）：

1. sha256：`libflutter.so` / `libapp.so` 均 **OK**（与 profile 一致）
2. 加载：两个 SO 由 Unidbg 原生 loader 加载，`libflutter.so base=0x12000000`，init_array 执行
3. 指纹：`Dart_Initialize` 前 32 字节机器码 **一致**（`fd7bbaa9…5bd03bd5`）
4. flags：`initialized_ @0x12af70ec 0→1`、`precompiled_mode @0x12af10b8 0→1`
5. 构造 `Dart_InitializeParams`（version=9、vm snapshot 指向 libapp、entropy 桩 `mov w0,#1; ret`）
6. 调用 `Dart_Initialize` → 返回 `0xffffffffffffffff`（-1），**未返回 NULL**

SVC 轨迹定位卡点（`InterruptHook` 打印 x8/x0..x3，只读不改语义）：

```
SVC#10 nr=222 x0=0x0 x1=0x1fffff000 x2=0x0 x3=0x4022
```

`nr=222` 是 ARM64 `mmap`；`x1=0x1fffff000`（≈8GB）是 Dart `VirtualMemory::Reserve`
为压缩指针堆保留的连续 PROT_NONE 地址空间，`x3=0x4022` 含 `MAP_ANONYMOUS|MAP_PRIVATE`。

随后 Unidbg 抛 `BackendException: mem_map address=0x12c83000, size=0, perms=0x0`，
`callFunction` 将其吞成返回值 -1。

**根因（反编译 Unidbg 0.9.9 `ARM64SyscallHandler.mmap` 确认）**：

- handler 读 `x1`（length）用 `Number.intValue()` → 32 位，`0x1fffff000` 截断为负
- `Memory.mmap2(long start, int length, int prot, int flags, int fd, int offset)` 的 length 本身就是 `int`
- 因此 Unidbg 0.9.9 **在 API 层面无法表达 ≥4GB 的 mmap**，Dart 的 8GB 保留区必然失败

卡点已工具化为 `GateAResult.blocker=LARGE_MMAP_UNSUPPORTED`，由 `lastMmapLen >= 0x100000000` 判定。

## 补环境账本（关卡 A 实测）

```
补环境账本 5 笔；clean=false；含非预期=true
  [MEMORY_PATCH] init_array | libflutter init_array 由 Unidbg 加载器执行 | 已知
  [FLAG] Flags::initialized_ | 0x12af70ec: 0->1 | 已知
  [FLAG] FLAG_precompiled_mode | 0x12af10b8: 0->1 | 已知
  [MEMORY_MAP] params+entropy RWX 页 | 0x12c82000 size=0x200 | 非预期
  [SYMBOL_STUB] entropy_source | mov w0,#1; ret @0x12c82100 | 非预期
```

带补环境，结果不标 clean。账本机制按方案要求落地。

## 边界与后续

- **此路当前不可通**：关卡 A 卡在 Unidbg 内存 API 的 32 位 mmap 上限。继续需要子类化
  `AndroidARM64Emulator` 覆写 `createSyscallHandler`，把 8GB 保留区拆成多段或改为占位映射——
  属于补环境且会引入更多非预期项，且后面还有 TLS（emutls）、线程（GC 后台线程）、信号（safepoint）
  三道更深的墙。按方案纪律，不伪造通关，如实停在关卡 A。
- **快照路线不受影响**：`snapshot/` 包与 Unicorn 侧代码零改动，Maven 34/34 无回归。
- **当前可交付的真实能力仍是**：真机 oracle（`e9invoke/e20hash`）+ 静态机器码判定具体加密方式；
  含 JIT 长函数按 E38 的迭代调试（真机断点 → 离线重放 → 回真机再抓）。

## 复现

```
cd faee-unidbg && mvn -o test -Dtest=DartVmRuntimeTest
```
