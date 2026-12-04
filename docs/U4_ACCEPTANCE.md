# U4 验收报告 — Dart AOT 函数独立执行（2026-12-04）

## 里程碑达成

**U4 核心验收：真实 Dart 业务函数脱离原 App 进程、在 Unidbg 中独立执行，且与真机结果一致 —— 达成（18/18）。**

目标函数：BilldDesk 私有业务函数 **ddg**（fn=00398381, lib=pri, 入口 libapp.so+0x3d66c8），
语义：ASCII 大写转小写（静态反汇编独立得出 + 真机 18 组 e9invoke 验证）。

```
ddg(65)->97  ddg(66)->98  ddg(90)->122   'A'->'a' 'B'->'b' 'Z'->'z'
ddg(0)->0    ddg(42)->42  ddg(-5)->-5    恒等/负数路径
ddg(65536)->65536                          大 Smi
ddg(97)->97  ddg(91)->91  ddg(32)->32    非大写不变
```

## 各步骤交付

| 步骤 | 交付 | 状态 |
| --- | --- | --- |
| 10 函数描述系统 | `dart/function/FunctionDescriptor`（JSON 导入导出）+ `FunctionRepository`；地址一律存「模块内 vaddr」，运行时加基址——**通用代码零 App 地址写死** | ✅ |
| 11 调用约定适配 | `DartCallingConvention`（仅收录经真机验证的 `smi-stack-arg0`，未验证约定显式拒绝）+ `DartArgumentMarshaller`（Smi 编码/Dart SP/参数槽）+ `DartReturnValueReader`（Smi 算术右移解码） | ✅ |
| 12 函数调用器 | `DartExecutionContext` / `DartFunctionInvoker`（入口映射校验、寄存器清场、maxInsns 保护、停靠页落点检查）/ `DartExecutionResult` / `DartExecutionException` | ✅ |
| 13 运行时依赖 | EventMemHook（读/写/取指未映射位图）+ InterruptHook 捕获全部外部事件；**未实现即报错，无空 Stub**；THR 栈阈值补丁透明记录在 `ctx.patches` | ✅（ddg 全程外部调用 0 次） |
| 14 真机对照 | `DartFunctionInvokerTest.testDdgMatchesDeviceTruth`：U3 恢复的快照环境 + 真机 truth 逐值对照 | ✅ 18/18 |

## 测试明细（DartFunctionInvokerTest 4/4；全量 16/16，连跑两遍稳定）

1. `testDdgMatchesDeviceTruth` — 18 组真机 truth 全一致；`ctx.patches` 记录 THR+0x48 补丁；外部调用计数为 0
2. `testInvalidEntryRejected` — 入口不在已映射内存 → `DartExecutionException`
3. `testUnverifiedCallingConventionRejected` — 未验证约定（`c-abi-guess`）→ `IllegalArgumentException`
4. `testInstructionLimitProtection` — maxInsns=0 → 干净失败不挂死（无限循环防线）

## 执行环境与既有里程碑的关系

- 现场来自 **U3 恢复的 BilldDesk 真机快照**（libapp.so 按真机 bias 映射 + THR/PP/dispatch/堆对象图原样恢复），不是 E24 的合成加载——比 M1 的 Unicorn 版更接近真实进程
- 与 E24（Unicorn）同一函数、同一 18 组 truth，**双引擎（Unicorn / Unidbg）结果一致**，交叉印证调用约定正确
- ddg 是纯整数函数（不触 PP/dispatch/对象池），但执行环境已具备完整对象图——复杂对象参数函数在 U5/U6 断点调试中验证

## 踩坑记录（沉淀）

1. `EventMemHook.hook` 实际签名 `(Backend, long addr, int size, long value, Object, UnmappedType)`；`hook_add_new(EventMemHook, int 位图, Object)` 位图用 `UC_HOOK_MEM_{READ,WRITE,FETCH}_UNMAPPED`
2. 停靠页必须 RWX：Unicorn2 在 `emu_start` 的 until 命中前会对 LR 目标先取指，RW 页报 `UC_ERR_FETCH_PROT`（U1 代码页恰好 RWX 未暴露）
3. Java 正则 `\\[\\s*(-?\\d+)...` 在 shell heredoc 中转义极易错位——改为括号配对解析 truth 数组
4. `param_count` 整数字段在 JSON 里没有引号，字符串正则抓不到——数字字段单独处理

## 已知边界（带入 U5）

- 当前仅 `smi-stack-arg0` 一种约定；实例方法 receiver / Closure / 多参数 / 返回堆对象的约定需逐个真机验证后加入
- 堆分配返回值路径（boxing 0x7ba44c）未走到——Smi 范围内整数不触发
- `functions/ddg.json` 的 truth 内嵌快照版本偏移，换 App/版本需重新 profile（符合步骤 24 版本 Profile 要求）

## 交付物

- `faee-unidbg/src/main/java/com/faee/unidbg/dart/function|call|execution/`（9 类）
- `faee-unidbg/functions/ddg.json`（含 18 组真机 truth）
- `faee-unidbg/src/test/java/com/faee/unidbg/test/DartFunctionInvokerTest.java`（4 测试）
- `faee-unidbg/logs/u4_all_tests.log`、`u4_all_tests_2nd.log`
- E26 Python 回归重跑：PASS 7/7（`unicorn_poc/u3_out/e26_regression.json`）

## 结论

**U4 验收通过。至此 U1–U4 全部达成：Unidbg 已能加载 Flutter SO、恢复真机对象堆、独立执行真实 Dart 业务函数并得到与真机一致的结果。**

下一步：U5 —— 动态调试器（断点系统、执行控制、寄存器/参数/返回值/内存查看），底层能力（CodeHook/Debugger/EventMemHook）均已在 U1/U4 验证过。
