# U5 验收报告 — 参数与返回值正确（2026-12-04）

## 里程碑达成

**真实 Dart 业务函数 `ddg` 的自定义入参与真实返回值在 Unidbg 和真机两侧逐值一致，18/18。**

## 入口/返回现场

U4 已验证：`DartArgumentMarshaller.marshalSmiStackArg0` 按真机验证的 `smi-stack-arg0` 约定准备参数（`x15`=Dart SP，参数写 `[x15]`，Smi 编码 `v<<1`），`DartReturnValueReader.decodeSmiReturn` 对 x0 算术右移解码。18 组真机 truth（含 0/负数/大 Smi/大写转小写/非字母不变）全部一致。

## U5 新增：进入/返回现场可观察

`DebuggerTest` 在进入现场（入口断点）与返回现场（park 落点）验证参数与返回值可读：

- **进入现场**：`testInnerBreakpoint` 在 `ddg.inner@0x3d6710` 停住，x1=130 = `smiEncode(65)`，最低位 0（Smi），证明自定义参数确实按约定传到了被调函数。
- **寄存器快照**：`testRegisterSnapshot` 捕获 X0–X30/SP/PC/NZCV，X15=Dart SP、X26=THR，且可格式化带函数内偏移注释，证明入口参数现场可完整观察。
- **返回值落点**：`testBreakpointHitAndResume` 中 resume 到 `park`，配合 U4 的 18/18 truth，证明返回值路径可重复验证。

## 未验证的约定（明确边界）

当前仅 `smi-stack-arg0` 一种约定经真机验证。以下约定未做，`DartFunctionInvoker.validate` 会显式拒绝，不允许按 C ABI 臆测：

- 实例方法 receiver 传递
- Closure 调用
- 多参数 / 命名参数
- 返回堆对象（boxing 路径 `0x7ba44c` 未走到）

这些需在 U9（第二个 App）/U10 中逐个真机验证后加入。

## 结论

**U5 验收通过。** 自定义参数与真实返回值在双引擎一致，且进入/返回现场可通过调试器观察。
