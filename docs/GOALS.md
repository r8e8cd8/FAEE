# FAEE 目标清单与逐项核对

> 权威口径：本文把 FAEE 的目标拆成可核对的条目，逐条记录成功标志与当前状态。
> 定位见 [`POSITIONING.md`](POSITIONING.md)，技术路线见 [`UNIDBG_ROADMAP.md`](UNIDBG_ROADMAP.md)。
> 最后核对：2026-12-06（U11 关卡 A + 独立 VM 叶子 truth 4/4 + 自定义参数传递 + 业务函数 9/9 truth 全过
> + **eBay 3.6.2 跨版本执行链 + 真机 oracle 逐字段一致** + **闲鱼 2.19.6 符号错位边界实测（关卡 A 未通过，如实入账）**
> + **N1 补丁消融（DLRT 冗余 / initialized_ 必需 / precompiled_mode 影响 ToString）**
> + **Q1 收口：null_ 哨兵不需恢复，profile 可完全无 sentinels，无 null_ profile 跑通完整链并与真机逐字段一致**
> + **Q3' 闭环并产品化：活 VM 内直接跳 AOT code entry，0 次 Dart API、停在自身 ret、X0=compressed Smi；能力固化为 `AotDirectEntryExecutor`，跨参数/返回类型 3 条 + 跨 Dart 版本 1 条调用全过**
> + **Q3' 突破复杂业务函数：`_parseEntry` 9 组真机 truth 输入脱离 Dart API 直接回放全过，返回 ChangelogEntry 逐字段对齐真机（推翻"Q3 仅限叶子"边界）**
> + **Q3' 现场复用：录一次 AOT 现场，仅改写 r2/r15 参数寄存器即可驱动不同 Smi 结果（不必每组参数重新录现场）**
> + **Q3' 从零构造 Smi 参数：只录一次基线现场，之后 0 次 Dart API，直接改写堆对象 Smi payload，4/4 组参数对齐（给定参数值 → 直接执行）**
> + **Q3' 从零构造 String 参数：复杂业务函数 `_parseEntry` 只录一次现场、0 次 Dart API、改写堆里 String data+length 构造 9/9 组真机输入全对齐（复杂业务函数完全脱机参数化）**；
> Maven `mvn -o test` 全量通过；inspector 本环境离线自检 38 项全 ok，37 passed / 1 skipped——缺 unicorn 导致
> ReplayTests 整类跳过；装 unicorn 的环境历史 41/41）。

## 目标总纲

**填补 Flutter Dart AOT 从「只能静态分析」到「独立模拟执行 + 动态调试」之间的技术缺口。**

```
APK → IDA/Blutter 定位函数 → FAEE 构建 Runtime 并独立执行
    → 下断点 → 看参数/返回值/对象 → 分析内部逻辑
```

**不做**：不重造 IDA / 静态分析器；不做通用 ARM64 模拟器。
**对标**：Unidbg 模拟 Native 环境执行 SO，FAEE 模拟 Dart 环境执行 Dart 函数。

---

## 逐项目标

### 目标 1 — 独立模拟执行（脱离原 App 跑 Dart 函数）

- **成功标志**：不启动目标 App，构造环境，传自定义参数，得到与真机一致的返回值。
- **当前状态**：⚠️ **部分达成**。
  - ✅ 快照路线：真机断点现场 → 离线恢复执行，ddg 18/18（E30）、AOT 叶子闭包 4/4 逐字段一致（U9）。
  - ✅ U11 关卡 A：`Dart_Initialize` 在模拟器内真实返回 NULL（补环境，非 clean；svc=52，无 FATAL 输出）。
  - ✅ **独立 VM 函数级 truth 4/4**：不依赖真机快照，在初始化后的 VM 内用官方 `Dart_InvokeClosure`
    调用 U9 四个 AOT 零参数叶子，cid / ToString / 返回对象 0x20 字节与真机 truth 全部一致。
  - ✅ **自定义参数传递已验证**（U11 第三阶段，`U11ArgInvokeTest` 2/2）：
    - `Dart_NewInteger` 构造 int 实参，参数敏感闭包 `max(3,7)→7`、`max(10,2)→10`，返回值随实参变化且符合 Dart 语义。
    - `Dart_NewStringFromCString` 构造 String 实参，Dart 官方报错精确显示
      `Tried calling: _emptyPatterns("z:")` / `Found: _emptyPatterns()`，证明实参真实抵达调用点且被正确计数。
  - ✅ **堆分配型业务函数 9/9 truth 全过**（U11 第四阶段）：`_parseEntry(String)` 曾触发
    `object.cc:9223 unreachable code`；复用真机 E12 结论置 `FLAG_interpret_irregexp=1`（走解释执行）后消除。
    9 组自定义 String 实参在独立 VM 内真实执行，返回的 `ChangelogEntry` 四字段
    （category/breaking/text/scopes）与真机 `e2e_validation_report.json` oracle **逐字段一致 9/9**。
    `U11ArgInvokeTest#testParseEntryTruthMatrix` 强制断言；Maven 49/49。
  - ✅ **跨 Dart 版本执行链验证（eBay Motors 3.6.2，`U11CrossVersionRuntimeTest`）**：
    `Dart_InitializeParams.version` 由 profile 提供（3.11.5=9 / 3.6.2=8），关卡 A 在 3.6.2 上真实返回 NULL
    （svc=53、8GiB mmap 拦截 1 次、MAP_FIXED→mprotect 1 次、PR_GET_NAME 1 次）；
    同一套 Closure 扫描 + 官方 `Dart_InvokeClosure` 在 3.6.2 上调用
    `_newEmpty→"{}"`、`max(3,7)→7`、`max(10,2)→10`。随后用同一 `.vm.json` 自动生成的
    3.6.2 版真机 C 探针（`gen_ebay_probe.py`）在 Pixel 6 上采集 oracle（`host/ebay_e*_raw.log`）：
    `_newEmpty` 的真机 cid=20683 / ToString / 返回对象 0x20 字节与独立 VM **逐字节一致**，
    `max` 两组返回值也一致（`unicorn_poc/u9_out/ebay_truth.json` 断言）。
    实测 cid 20683 vs LocalSend 88，证明布局随版本变，不能套用解码器。
  - ✅ **Q3' 活 VM 内直接跳 AOT code entry（2026-12-06 晚，2/2 PASS）**：
    `Q3LiveAotEntryTraceTest` 在 eBay 3.6.2 活 VM 内录到 `max(3,7)` 真实 AOT 现场：
    358 条指令、入口 `0x13b83c5c`、ret `0x13b83d94`、LR `0x1286b4cc`。
    `Q3LiveDirectEntryTest` 从入口直接 `emu_start`，全程 0 次 `Dart_*` API，CodeHook 在 AOT
    自身 `ret` 前精确停靠（不能用 `emu_start` 的 `until`，会越 TB 进入 Dart API 尾段并写 `0x28` 崩溃），
    0 次未映射访问；X0=`0x10000000e` = 运行期 reserve 推出的 `heapBase 0x100000000 + Smi(7)<<1`，
    与正常调用 `max→7` 语义一致。至此 Q1/N1/Q3' 三个可行性未知数全部闭环。
  - ✅ **Q3' 能力产品化与跨函数验证（2026-12-06 晚续）**：录制/回放固化为
    `vm/AotDirectEntryExecutor.record/replay`（主代码）。`Q3DirectMultiFunctionTest` 在同一活 VM
    验证 `max(3,7)→Smi 7`、`max(10,2)→Smi 10`、`_newEmpty→非 0 对象指针` 共 3 条，全部
    `faults=[]`、停在录制 ret，证明同一执行器跨参数/返回类型可复用。
    注意：录制期 AOT 命中数（358/339/1581）≠ 回放指令数（160/141/170）；Hook 在 ret 执行前读到的
    `retX0` 不等于 `emu_stop()` 后的 `endX0`，不能当返回值断言基线。
  - ✅ **Q3' 跨 Dart 版本验证（2026-12-06 晚续）**：`Q3CrossVersionDirectTest` 在 billd 3.10.8
    （params v9，区别于 eBay 3.6.2 的 v8）上关卡 A 通过，并以 `identityHashCode(3)` 直接回放：
    125 条指令、0 fault、停在 ret，`endX0=34803<<1` 与正常调用 ToString 严格一致。
    证明执行器跨 Dart 版本可用。billd 的 `max` 是 double 签名且 profile 无 `Dart_NewDouble`，
    未跨版本通过（如实记录，不包装）。
  - ✅ **Q3' 突破复杂业务函数（2026-12-06 晚续，`Q3BusinessFunctionTest` 1/1、矩阵 9/9 PASS）**：
    localsend 3.11.5 的 `_parseEntry(String) -> ChangelogEntry`（堆分配 / 多 basic block /
    RegExp 解释执行）脱离 Dart API 直接回放。9 组真机 truth 输入（来自 `e2e_validation_report.json`）
    全部 `faults=[]`、`stoppedAtRet=true`、精确停在录制 ret，1600~3800 条回放指令；
    返回 X0（tagged 指针）经 `DartVmRuntime.decodeChangelogEntryAt()` 解码后
    category/breaking/text/scopes 与真机逐字段一致。新增 `decodeChangelogEntryAt(taggedObj)`
    按对象指针直接解码（不经 handle/Dart API），原 `decodeChangelogEntry` 委托它、行为不变。
    **推翻此前"Q3 只适用于单次进入 AOT 的叶子函数"边界**——复杂堆分配业务函数也能直接执行且结果正确。
    边界仍是 localsend 单 App、运行期 `clean=false`，不宣称任意 App 的任意复杂函数已通。
  - ✅ **Q3' 现场复用 + 参数寄存器改写（2026-12-06 晚续，`Q3ArgRewriteTest` 1/1 PASS）**：
    `max(3,7)` 与 `max(10,2)` 的 AOT 现场入口/ret/sp 完全相同，仅 r2（boxed int 堆对象指针）
    与 r15 两个寄存器不同——参数完全由这两处携带。录 A 现场后仅替换 r2/r15 为 B 的值再回放，
    得到 `Smi(10)`（141 指令、0 fault、停 ret），与 B 真值一致。证明栈/context/THR 现场可复用、
    结果由参数寄存器决定，不必每组参数都重新调用 Dart API 录现场。
    边界：r2 指向的 boxed int 由正常调用分配、复用同一 VM 内对象，不宣称从零构造任意参数。
  - ✅ **Q3' 从零构造 Smi 参数（`Q3ParamConstructTest` 4/4 PASS）**：去掉上一节"录第二组现场取 r2/r15"
    的依赖。dump boxed-int 对象布局得 `[raw+16]` 高 32 位 = Smi(a)、`[raw+24]` = Smi(b)。
    只录一次基线 `max(3,7)` 现场，之后全程 0 次 Dart API，直接改对象 payload 驱动
    `max(10,2)→10`、`max(42,9)→42`、`max(100,100)→100`、`max(7,3)→7`，全部 0 fault、停 ret、
    X0=heapBase+Smi(预期)<<1。朝"给定函数入口 + 给定参数值 → 直接执行"迈出关键一步。
    边界：初始现场仍需一次正常调用录制；只验证 Smi 参数。
  - ✅ **Q3' 从零构造 String 参数（`Q3StringParamConstructTest` 9/9 PASS）**：闭合复杂业务函数完全脱机。
    dump OneByteString 布局得 `[data-16]`=对象头/class（值固定不能动）、`[data-8]`=length Smi、
    `[data+0]`=ASCII data。只录一次最长输入（31 字符）现场，之后 0 次 Dart API，
    直接改 data 字节 + length 构造 9 组真机输入（10~31 字符，含不等长/breaking change），
    返回 ChangelogEntry 逐字段对齐真机 truth，全 0 fault、停 ret。
    初版误把 `[data-16]` 当 hash 清零导致读 `addr=0x10` 崩溃，保留后正常——已如实记录。
    边界：目标不能长于基线（data 越界）、只验证 ASCII OneByteString（UTF-16 未覆盖）、对象类型参数仍需手写分配布局。
  - ✅ **Q3' 现场动态调试（2026-12-06 晚续）**：`AotDirectEntryExecutor.restore()` 只写回现场供调试器接管；
    `Q3DirectDebugTest` 在 eBay 活 VM AOT 现场上验证断点命中（PC 停在入口、x26=THR 现场可读）、
    `stepInto` 单步前进 4 字节，1/1 PASS。"独立模拟执行 + 动态调试"在 Q3 现场闭环。
  - ❌ 尚未证明"任意 App / 任意 Dart 版本"的业务函数都可达：逐字节 truth 仅 LocalSend 3.11.5 的 `_parseEntry`；
    `interpret_irregexp` flag 偏移需按版本重新定位（见通用性目标 4）。
  - ❌ JIT/运行期生成代码的长函数未打通。
- **判定**：**传参→执行→对象解码→真机真值比对**的完整闭环已在真实业务函数上打通（9/9）；
  执行链与真机 oracle 逐字段比对已在第二个 Dart 版本上跑通，分水岭推进到"第二个版本的业务函数复杂对象解码 + JIT"。

### 目标 2 — 动态调试（断点、单步、参数、返回值、调用轨迹）

- **成功标志**：函数内部断点、单步、寄存器/内存观察、调用链追踪。
- **当前状态**：✅ **达成**。U6/U7，12/12 测试；入口/inner 断点、条件断点、单步、步过、调用链、内存查看全通。

### 目标 3 — Dart 对象动态解析

- **成功标志**：识别并查看任意真实 Dart 对象。
- **当前状态**：⚠️ **部分达成**。String/Array/Instance/Closure 可解码；Map/Set/TypedData/Record 等未覆盖。

### 目标 4 — 通用性（跨 App / 跨 Dart 版本）

- **成功标志**：给任意 Dart 版本的 App 一个函数地址，即可加载、执行、调试，无需为每个 App 重做。
- **当前状态**：⚠️ **底座通用，执行链 + 真机 oracle 已在两个 Dart 版本打通**。
  - ✅ 零改动跨版本：3 个闭源 App / 3 个 Dart 版本（Billd 3.10.8、LocalSend 3.11.5、eBay 3.6.2）的 AOT 加载、配置生成、sha256 校验全通。
  - ✅ 配置自动化：`gen_probe_config.py` 从官方符号表自动生成 41 项偏移；版本差异自动降级——3.6.2 缺 DLRT 槽记 0、`Dart_InitializeParams.version` 按 Dart 版本写 8/9。
  - ✅ **eBay 3.6.2 独立 VM 初始化 + 叶子/带参调用 + 真机 oracle 逐字段一致**（`U11CrossVersionRuntimeTest`，二进制不入库故缺文件时跳过）：关卡 A、8GiB mmap、`_newEmpty`、`max` 均通；`_newEmpty` cid/ToString/0x20 字节逐字节一致。
  - ✅ **真机 C 探针可自动跨版本生成**：`gen_ebay_probe.py` 从 `.vm.json` 替换 32 API / 4 snapshot / 3 flag / null / DLRT / 指纹 / InitializeParams version=8，逐项断言命中，不手改源码。
  - ❌ eBay 的复杂业务函数（如 LocalSend `_parseEntry` 式的 String→对象）尚未做真机 oracle；C 探针的对象布局解码器仍绑 3.11.5。
  - ❌ **第 4 个 App（闲鱼 2.19.6）关卡 A 未通过**：官方 `symbols_2.19.6.zip` 的 libflutter.so 与 APK 内 SO
    虽同为 2.19.6 但属不同构建、代码段布局不同；符号表 `Dart_Initialize@0x818a90` 在 APK SO 里是函数中间，
    跳过去立即返回 -1 且零 syscall。配置层已正确（version=7、DLRT 全 0），但静态符号偏移不可移植。
    详见 `docs/IDLEFISH_SYMBOL_MISALIGNMENT.md`；`U11IdlefishRuntimeTest` 断言这一已知阻塞可复现，**不是通过证明**。
  - ❌ 快照 truth 4/4 绑定原验证设备，不宣称跨设备/跨 OS 版本通用。
  - ✅ **N1 补丁消融已闭环（2026-12-06，eBay 3.6.2）**：`initialized_` 是硬性前置（跳过即 `VM Flags not initialized`）；`precompiled_mode` 不影响初始化与原始字节，但 `ToString` 依赖它；**DLRT 函数地址补丁在这条调用链上冗余**（跳过仍逐字段一致）。无符号接入必须恢复的变量由此收窄，N2 生成器很可能不必恢复 DLRT 函数地址。详见 `实验记录.md` §N1。
  - ✅ **Q1（null_ 无符号恢复）已降级为「不需要恢复」（2026-12-06 晚）**：compressed-heap 基址 = 模拟器自己拦截 8GiB mmap 的 `lastAddr()`，零符号、零 Dart 对象分配。两版本等价性实测（`null_` 哨兵 / API 对象指针 / reserve 三者均为 `0x100000000`）；`heapBase()` 默认改走 reserve，`sentinels` 变为 profile 可选字段，生成器把 `null_` 降为 optional；新增 `U11NoNullSentinelProfileTest` 用**完全删掉 `sentinels` 的 profile** 跑通完整调用链并与真机 oracle 逐字段一致。N6 剥离 SO 复核（修正 `find_version_cmp` 的 ldr/cmp 配对判据后）在 3.6.2 与 3.11.5 均 **6/6**。详见 `实验记录.md` §Q1。
  - ✅ **配置生成改为通用接入**：`gen_probe_config.py` 改为 `--target SPEC.json` / `--targets-dir` 数据驱动，任意新 App 零代码改动；ABI 版本按 Dart 版本查表、未登记直接报错；新增「符号源与 APK 内 SO 同构建」闸门，闲鱼类错位由机器拒绝而非人工判断。
- **判定**：通用性的敌人是 **Dart 版本**不是 App；关卡 A、函数级调用与真机 oracle 比对已在 3.11.5 与 3.6.2 两个版本上验证，
  但仍缺第二个版本的复杂业务对象解码与 JIT 边界，执行层"真通用"尚未达成。

### 目标 5 — 端到端加密函数还原（业务验证）

- **成功标志**：从闭源 App 中不靠源码，取得真实加密函数输入输出并还原算法。
- **当前状态**：✅ **达成**。Billd/LocalSend 加密原语 40/40、闭源黑盒 40/40（真机唯一真值）；eBay 3.6.2 的 `RSA_ECB_PKCS1Padding` / `AES_CBC_PKCS7Padding` 已复核为字段名字符串，SHA-256 K 常量 0/64、AES S-box 不存在、E18e hash 家族 0，`verdict=NO_CONCRETE_CRYPTO_ANCHOR`（不是「App 没有加密」，而是当前样本无可定位的具体函数锚点）。

### 目标 6 — 工具化（形成完整框架）

- **成功标志**：CLI、静态产物导入、CI 自检、可复现入口。
- **当前状态**：✅ **达成**。U10：`faee_cli.py`、`ExternalStaticImporter`、自检 41/41；上线/发布待确认。

---

## 总览

| # | 目标 | 状态 | 一句话依据 |
|---|---|---|---|
| 1 | 独立模拟执行 | ⚠️ 部分 | 快照路线通；独立 VM 关卡 A + AOT 叶子 truth 4/4 + 业务函数 9/9 truth；eBay 3.6.2 跨版本执行链 + `_newEmpty`/`max` 真机 oracle 逐字段一致；Q3' 活 VM 内直接跳 AOT code entry 已固化为 `AotDirectEntryExecutor`，跨参数/返回类型 3 条 + 跨 Dart 版本（billd v9）1 条全过；**复杂业务函数 `_parseEntry` 9 组真机 truth 输入直接回放全过（脱离 Dart API、返回对象逐字段对齐真机）**、现场复用+参数寄存器改写可驱动不同结果、**Smi 参数从零构造 4/4 + String 参数从零构造 9/9（只录一次现场、0 次 Dart API、直接改堆对象 payload；复杂业务函数两类参数完全脱机参数化）**；仍 `clean=false`、JIT 长函数/对象类型参数从零构造/UTF-16 String/第二版本复杂对象未通 |
| 2 | 动态调试 | ✅ 达成 | U6/U7 12/12 |
| 3 | 对象动态解析 | ⚠️ 部分 | 4 类可解码，非全覆盖 |
| 4 | 通用性 | ⚠️ 底座通 | 3 App/3 版本零改动；Q1 null_ 已不需恢复、profile 可无 sentinels；闲鱼 2.19.6 符号源与 APK SO 不对齐，关卡 A 未通过 |
| 5 | 加密函数还原 | ✅ 达成 | 40/40 + 40/40 真机真值 |
| 6 | 工具化 | ✅ 达成 | CLI/导入/CI 41/41 |

**6 项中 3 项达成、3 项部分达成，0 项完全失败。**

---

## 诚实边界（写入即承诺，不夸大）

- **做不到**：加固/反调试 App 拿不到干净 SO；"输入 APK 自动指出哪个函数是加密"（那是 IDA/Blutter 的活）；冷门/私有 Dart 分支。
- **不宣称**：含 JIT 的任意 Dart 长函数一次快照跑到底；跨设备/跨 OS 版本 truth 通用；
  U11 独立 VM 是 clean 执行（实际有 12+ 笔补环境，`clean=false`）；
  独立 VM 已能跑任意 Dart 函数并与真机一致（当前仅 LocalSend 3.11.5 的零参数 AOT 叶子 4/4 +
  业务函数 `_parseEntry` 9/9 truth；eBay 3.6.2 只有 `_newEmpty`/`max` 的真机 oracle（无复杂业务函数）；
  都需要补环境（12+ 笔，`clean=false`）；跨 App/版本的复杂对象解码与 JIT 仍未通）。
  闲鱼 2.19.6 关卡 A 明确未通过，不列入任何"已通"口径。
- **符号源前提**：U11 静态偏移路线只在"官方 symbols.zip 与 APK 内 SO 同构建"时成立，
  指纹校验是这道闸门；闲鱼是首个反例，遇到指纹不符必须停下，不得换指纹字节或平移地址凑结果。
- **补环境纪律**：所有模拟侧补环境进 `EnvLedger`（非白名单），结果不标 clean；测试只断言真实结果对象，不伪造绿灯。
