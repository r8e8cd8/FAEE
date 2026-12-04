# U5/U6/U7 验收报告 — 动态调试器（2026-12-04）

## 里程碑达成

**在真实 Dart 业务函数 `ddg` 上完成断点、单步、寄存器/内存观察与调用链追踪。全部在 U3 恢复的真机快照环境上执行真实机器码，非桩。**

测试：`DebuggerTest` 12/12；全量 Maven `mvn test` **32/32** 通过。

## 修复的真实缺陷

测试暴露并修复了 `FaeeDebugger` 三个真实 bug（不是测试写错）：

1. **入口断点被自己跳过**：`run()` 无条件把起始 PC 上的断点当作"已停住断点"并用 `stepOffAt` 跨过。修复：只有从 `PAUSED` 状态恢复（step/resume）时才跨过，全新从入口起跑必须让入口断点命中。
2. **step/runUntil 控制状态被清空**：`stepInto()`/`runUntil()` 先设 `stepMode`/`untilKind` 再调 `run()`，而 `run()` 开头把它们重置成 `NONE`，导致控制意图被抹掉、永远跑到底。修复：统一在 `run()` 返回前清理。
3. **无法预设落点**：`stepInto`/`runUntil` 要求 `park` 已由 `run()` 设置。新增 `park(long)` 允许首次运行前配置。

## 逐项验收

| 能力 | 测试 | 结果 |
|---|---|---|
| 入口断点命中 + resume 到返回 + 重复命中 | `testBreakpointHitAndResume` | PAUSED/BREAKPOINT → FINISHED，hitCount=1，再跑重新命中 ✅ |
| inner 断点 + 现场参数 | `testInnerBreakpoint` | 停在 `0x3d6710`，x1=130（65 的 Smi 编码，最低位 0）✅ |
| 条件断点 | `testConditionalBreakpoint` | 满足条件的命中，不满足的 hitCount=0 ✅ |
| 禁用断点 | `testDisabledBreakpointIgnored` | 不命中，直接 FINISHED ✅ |
| 单指令 | `testStepInto` | PC 前进一条，instructions=2 ✅ |
| 步过调用 | `testStepOverCall` | 停在 BL 返回地址，随后 resume 到 FINISHED ✅ |
| 跑到指定地址 / 返回 | `testRunUntilAndReturn` | inner 入口命中，返回停在 wrapper BL 下一条 ✅ |
| 指令数/超时上限 | `testInstructionAndTimeoutLimits` | LIMIT 干净停止，不挂死 ✅ |
| 寄存器快照 | `testRegisterSnapshot` | X0–X30/SP/PC/NZCV 齐全，X15=Dart SP、X26=THR，格式含 ddg 内偏移注释 ✅ |
| 调用链追踪 | `testCallTracerRecordsBlAndRet` | 记录 wrapper→inner 的 BL 和 RET，调用树含符号名，JSON 导出 ✅ |
| 内存查看 | `testMemoryViewer` | hexdump、diff、写后改字节、读参数槽跟踪 ✅ |
| 断点配置持久化 | `testBreakpointPersistence` | export/import JSON，标签/启停/地址一致 ✅ |

## 各测试类分布（全量）

- `Arm64ExecutionTest` 5/5
- `DartFunctionInvokerTest` 4/4
- `DebuggerTest` 12/12
- `FlutterSoLoadTest` 3/3
- `SnapshotRestoreTest` 4/4
- `StaticAnalysisImportTest` 4/4

## 边界

- 调试粒度是 ARM64 机器码层（寄存器、内存、Dart tagged 对象），不是 Dart 源码级局部变量。
- 调用约定仍只有 `smi-stack-arg0` 一种经过真机验证；实例方法 receiver / Closure / 多参数需在 U9/U10 逐个验证。
- 断点现场 PC 由 Unidbg/Unicorn 的 `emu_stop` 语义决定；测试只断言可观察量（PC=入口、X15/X26 现场值），不对 X30 具体数值做假设。
