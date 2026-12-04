# UNIDBG_API_MAP — U1 Task 2 技术调研（2026-12-04）

## 1. 版本选择

- 坐标：`com.github.zhkl0228:unidbg-android:0.9.9`（Maven Central 直供，2026-03 发布；经 [Maven Central](https://central.sonatype.com/artifact/com.github.zhkl0228/unidbg-android) / [libraries.io](https://libraries.io) 确认 0.9.9 为最新版）
- 传递依赖：`unidbg-api`、backend 实现（默认 Unicorn2，另有 dynarmic/hypervisor 后端可选）
- 决策：**用 Maven Central 依赖，不 fork 源码**。如后续需修改 Unidbg 内核（U3/U4 可能），再评估切换为本地源码模块。
- Java 版本：本机 JDK 21 满足要求。

## 2. 许可证

- Unidbg 仓库采用 **AGPL-3.0** 开源协议（GitHub zhkl0228/unidbg；Central 上的 POM 未声明 licenses，以仓库 LICENSE 为准）。
- ⚠️ 影响：AGPL 具有传染性——若 FAEE 以本模块提供网络服务，需开源该模块的修改与衍生代码。本地/CLI 工具形式使用不触发网络条款。**本项目为本地分析工具，按 AGPL-3.0 一并开源 FAEE 即可满足要求**（仓库已有 MIT LICENSE，发布前需在步骤 26 重新核对整体许可证策略，见 Known-issue）。
- 行动项（记入 U10 步骤 26）：整理许可证章节，明确 AGPL-3.0 边界。

## 3. 核心 API 对照表（ARM64 路线）

| FAEE 需求 | Unidbg API | 说明 |
| --- | --- | --- |
| 创建 ARM64 Emulator | `new AndroidEmulator.Builder(false).setProcessName("faee").build()` | false=32bit 关闭；`emulator.getBackend()` 取后端 |
| ELF 加载（U2） | `Memory memory = emulator.getMemory(); memory.setLibraryResolver(new AndroidResolver(23)); DalvikVM vm = (DalvikVM) emulator.createDalvikVM(apkFile); vm.loadLibrary(File, boolean forceCallInit)` | 直接给 `libapp.so`/`libflutter.so` 文件；unidbg 原生 ELF64 loader |
| 内存分配 | `UnicornPointer base = emulator.getMemory().mmap(length, UnicornConst.UC_PROT_ALL)` | 权限常量：`UC_PROT_READ/WRITE/EXEC/NONE` |
| 内存写入 | `backend.mem_write(Pointer/long addr, byte[] data)`；读 `backend.mem_read(addr, size)` | U3 快照恢复用 |
| 权限修改 | `backend.mem_protect(long addr, long size, int prot)` | 恢复区域权限（步骤 8） |
| 寄存器读写 | `backend.reg_read(Arm64Const.UC_ARM64_REG_X0)` / `reg_write(...)` 返回/接受 `Number/Long` | X0–X30、SP（`UC_ARM64_REG_SP`）、PC（`UC_ARM64_REG_PC`）、NZCV（`UC_ARM64_REG_CPSR`） |
| 指令执行 | `backend.emu_start(long begin, long until, long timeout, long count)` | timeout 微秒、count 指令数上限 → 步骤 16 的超时/最大指令保护 |
| 单步 | `emu_start(pc, pc + 4)` 或 count=1 | 步骤 16 |
| 代码 Hook | `backend.hook_add_new(CodeHook callback, long begin, long end, Object ctx)`；回调 `onAttach(Unit unit)` 内 `hook.onHook(backend, long address, int size, Object user)` | Trace / 断点基础 |
| 内存读写 Hook | `backend.hook_add_new(ReadHook/WriteHook, begin, end, ctx)` | 步骤 19 内存跟踪 |
| 异常处理 | `backend.hook_add_new(EventMemHook callback)`；`hook_hook_invalid(...) → boolean` 返回 false 表示未处理（终止） | 非法地址测试（步骤 4）、运行时依赖捕获（步骤 13） |
| 断点/调试器 | `Debugger dbg = emulator.attach(); dbg.addBreakPoint(long addr, BreakPointCallback callback)`；`dbg.addBreakPoint(addr, (emulator)->boolean)` 返回 false 暂停 | 步骤 15；条件断点在回调内自行判断 |
| Trace | `emulator.traceCode(long begin, long end)` 输出到 `Log`/stdout；`emulator.getBackend().emu_start` 配 CodeHook 自行记录 | 步骤 20 调用链追踪 |
| JNI 环境（U2） | `vm = emulator.createDalvikVM(); vm.setJni(new DvmObject<?>...)`; `vm.addNativeObject` | libflutter JNI 符号 stub |
| libc 符号 | `AndroidResolver` + `Symbol symbol = module.findSymbolByName("_malloc")`；`symbol.call(emulator, args...)` | libc/内存分配分类（步骤 13） |
| 模块信息 | `Module module = vm.loadLibrary(...)`；`module.base`、`module.size`、`emulator.getMemory().getLoadedModules()` | 记录两个 SO 基址（步骤 5） |
| 反汇编（U6/步骤 21） | Unidbg 内置 Capstone（`com.github.unidbg.arm.backend.capstone`）；或独立引 `capstone-api` | 不自行实现反汇编 |

## 4. 关键常量类

- `com.corn unicorn.Arm64Const`（unicorn 坐标 `com.github.zhkl0228:unicorn:2.x`）
- `com.github.unidbg.arm.context.RegisterContext` / `Arm64`（取 X0–X30/PC/SP 的封装视图，参数解析用）

## 5. 风险与待验证项（Task 3 编码时确认）

1. 0.9.9 的 `Backend` 接口与 0.9.x 文档差异（方法签名以实际 jar 反编译为准）。
2. `emu_start` 的 until 传 `until` 地址在 ARM64 上含 BL 的行为——需用测试机器码验证返回。
3. EventMemHook 对 UC_ERR_INSN_INVALID（非法指令）的回调时机。
4. AndroidResolver 提供的 libc 版本（23）与 libflutter 实际所需符号差异——U2 时盘点。

## 6. 结论

Unidbg 完整覆盖路线图所需能力（执行/内存/寄存器/Hook/异常/调试器/ELF 加载/Capstone），Task 3 可直接开工。API 细节以 0.9.9 实际 jar 为准，Task 4 测试将逐项落实上表。
