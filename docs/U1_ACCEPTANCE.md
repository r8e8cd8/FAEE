# U1 验收报告 — FAEE-Unidbg 建立独立 ARM64 模拟执行模块（2026-12-04）

## 验收条件逐项核对

| # | 验收条件 | 结果 | 证据 |
| --- | --- | --- | --- |
| 1 | 原 FAEE 项目正常运行 | ✅ | E26 回归重跑：`py -3.12 -I unicorn_poc/e26_graph_replay.py analysis/billd/lib/arm64-v8a/libapp.so --snap unicorn_poc/e26_out` → **PASS (7/7 checks)**（报告写入路径参数为目录导致末尾 traceback，7/7 校验在此之前已全部通过，与本次改造无关） |
| 2 | 原 Unicorn Sandbox 正常运行 | ✅ | `flutter-aot-inspector/sandbox/` 与 `faee_host*.c` 零改动（git diff 可证） |
| 3 | 新 Java 子项目独立编译 | ✅ | `mvn compile` BUILD SUCCESS（JDK 21 / Maven 3.9.5） |
| 4 | Unidbg ARM64 Emulator 成功初始化 | ✅ | `FaeeMain` smoke：`FaeeEmulator created … backend=UnicornBackend`（`faee-unidbg/logs/u1_smoke.log`） |
| 5 | 真实 ARM64 机器码成功执行 | ✅ | `testRealArm64Execution`：手工编码 `MOVZ X0,#100; MOVZ X1,#23; ADD X0,X0,X1; RET` → X0=123 |
| 6 | 执行结果符合预期 | ✅ | 同上断言通过 |
| 7 | 可以读取执行后的寄存器 | ✅ | `testRegisterReadbackAfterExecution`：X2/PC/NZCV/SP 全部读回并断言 |
| 8 | 可以输出执行轨迹 | ✅ | `testInstructionTrace`：CodeHook 捕获 4 条指令地址，首条=入口地址 |
| 9 | 测试可以重复运行 | ✅ | `mvn test` 连跑两次均 `Tests run: 5, Failures: 0, Errors: 0` |
| 10 | 所有修改均有 Git 记录 | ✅ | 本次提交：`docs/UNIDBG_ROADMAP.md`、`docs/UNIDBG_BASELINE.md`、`docs/UNIDBG_API_MAP.md`、`docs/U1_ACCEPTANCE.md`、`faee-unidbg/` 全部源码与日志 |

## 交付物清单

- **源代码**：`faee-unidbg/src/main/java/com/faee/unidbg/`
  - `FaeeMain.java` — 命令行入口（smoke 模式）
  - `emulator/FaeeEmulator.java` — AndroidEmulator 封装（创建/关闭、backend/memory 暴露）
  - `emulator/AndroidEnvironment.java` — libc resolver（AndroidResolver 23）、栈分配、DalvikVM 加载预留（U2）
- **Maven 配置**：`faee-unidbg/pom.xml`（`com.github.zhkl0228:unidbg-android:0.9.9` + slf4j + junit）
- **自动化测试**：`faee-unidbg/src/test/java/com/faee/unidbg/test/Arm64ExecutionTest.java` — 5 个测试
- **执行日志**：`faee-unidbg/logs/u1_test_*.log`、`faee-unidbg/logs/u1_smoke.log`
- **文档**：`docs/UNIDBG_BASELINE.md`、`docs/UNIDBG_API_MAP.md`、本报告

## 测试明细（Arm64ExecutionTest，5/5 PASS）

1. `testRealArm64Execution` — 真实机器码：MOVZ+MOVZ+ADD+RET，X0=100+23=123 ✅
2. `testInvalidAddressRaisesException` — 0x1000_0000_0000 未映射 PC → `BackendException(UC_ERR_FETCH_UNMAPPED)` ✅
3. `testInstructionTrace` — CodeHook Trace 4 条指令，地址序列正确 ✅
4. `testBreakpointHitAndContinue` — `emulator.attach().addBreakPoint` 命中于 +4（此时 X0=10），回调返回 true 继续 → 最终 X0=30 ✅
5. `testRegisterReadbackAfterExecution` — 执行后读 X2/PC/NZCV/SP ✅

## 调研修正记录（实际 API 以 0.9.9 jar 为准）

- Builder 实际类：`com.github.unidbg.linux.android.AndroidEmulatorBuilder.for64Bit()`
- 指针类型：`UnidbgPointer`（无 `UnicornPointer`）；`Memory.mmap(int, int)`
- 常量类：`unicorn.Arm64Const`（NZCV 常量名为 `UC_ARM64_REG_NZCV`，非 CPSR）
- `CodeHook`：`onAttach(UnHook)` + `hook(Backend, long, int, Object)` + `detach()`
- 断点：`Debugger.addBreakPoint(addr, BreakPointCallback{boolean onHit(Emulator, long)})`，true=继续
- **RET 语义**：ARM64 `RET` 跳转 LR(X30)，必须预设有效 LR，否则 unmapped fetch —— 已沉淀为测试约定（`RET_ADDR` 位于代码页尾部）

## 已知事项（带入下一阶段）

1. 许可证：Unidbg 为 AGPL-3.0，U10 步骤 26 需统一 FAEE 许可证策略。
2. Python 环境注意：系统默认 `python` 为 3.8.5（无 capstone），项目实际使用 `py -3.12`。
3. E26 回归脚本报告写入需传文件名（`--out` 传目录会 PermissionError），属既有脚本参数约定，非缺陷。

## 结论

**U1 验收通过。10/10 条件满足，测试 5/5 可重复 PASS，原有功能零破坏。**

下一步：U2 —— 加载 Flutter SO（libflutter.so / libapp.so）。
