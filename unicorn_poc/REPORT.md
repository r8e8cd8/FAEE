# Unicorn PoC 第一阶段报告:E16 ELF 加载 + E17 候选函数 + E18 独立执行

对象:BilldDesk v0.659.0 arm64 `libapp.so`
SHA256 `6bed9441a6d6324189a587051ec10f1039509f0ab4526c99e991a3a92c8ce846`(与 `profiles/billd-arm64.json` 一致)
Dart 3.10.8 / engine 587c18f8。日期 2026-12-03。

> 编号提醒:仓库里 E16/E17 已被「版本矩阵」实验占用。本目录内的 E16/E17 指独立执行 PoC 的阶段,建议立项时改用新编号。

## 目标收敛(2026-12-03):Flutter 专用 Unidbg —— 全部 Unicorn 验证的最终落点

**一句话目标**

> 做一个 Flutter 专用的 Unidbg:能够加载 `libapp.so`,恢复必要 Dart 运行环境,独立调用真实 Dart AOT 函数,并提供可控的动态调试能力。

**第一阶段刻意不做的事**

- 不支持整个 Dart VM(不做完整 isolate 调度、GC、全量内置库)。
- 不支持所有 Flutter App(只盯一个真实 App、一个真实业务函数)。
- 不以"覆盖多版本"为目标;版本适配是收敛达成之后的事。

**第一阶段的验收定义(做到即算达成)**

1. 一个真实 App 的一个真实业务函数,在**脱离原 App 完整启动流程**的情况下成功执行。
2. 执行过程中能**下断点、查看内部状态**(当前可落地的是机器码层寄存器/内存;能否映射到 Dart 变量另行界定,不混入验收线)。

**E16–E22 与目标各环节的对应**

| 已验证 | 对应目标里的哪一环 |
|---|---|
| E16 ELF 映射、E17 入口枚举 | 加载 `libapp.so` |
| E18 叶子函数执行 + 真机逐值对照 29/29 | 独立调用真实 AOT 函数(纯寄存器子集) |
| E19 tagged 堆 / E20 PP+dispatch / E21+E22 dump→decode→重放 | 恢复必要 Dart 运行环境(最小子集) |

**仍缺的一环:下一步全部工作指向这里**

- 有 caller、依赖 PP/堆/THR 的真实业务函数,在沙箱里端到端执行。
- 可控的断点/单步/状态查看:Unicorn hook 机制已具备(`e22_pipeline.py` 有真实机器码重放),但尚未做成可交互的动态调试能力。

详细的目标与验收口径见 `../flutter-aot-inspector/docs/NORTH_STAR.md`。

## E18 结论(第一阶段):通过 —— 第一道门槛已过

三个真实 AOT 函数在脱离原 App 的 Unicorn 环境中执行,返回值与 Dart 3.10.8 SDK 参考实现逐点一致:

| 目标 | 入口 | 测试点 | 结果 |
|---|---|---|---|
| B06 `SystemHash.hash2(v1,v2,seed)` | `0x37ed40` | 7 组(含全 0、32 位上限、非零种子) | 全部一致 |
| B05 未装箱 64 位 `max` | `0x47c01c` | 6 组(含 INT64_MIN/MAX、负数) | 全部一致 |
| B01 常量(返回 Smi 1) | `0x692e84` | 1 组 | 一致 |

执行环境:加载基址 `0x400000`,Dart 栈放在 x15,LR 指向停靠页(每个函数都以 `ret` 正常返回),Runtime 寄存器 x21/x22/x24/x26/x27/x28 预置哨兵值,执行后原样未动——证明这些函数确实不依赖 Runtime 状态,不是恰好没崩。

参考实现是 `sdk/lib/internal/internal.dart @3.10.8` 的 `SystemHash`(副本在 `ref/internal.dart.3.10.8`),不是凭记忆写的;`hash2(v1,v2,seed)` 的参数顺序由调用点证据确认(`0x59d070: mov x3,#0; bl 0x37ed40` 即 seed=0)。

**这意味着第一道门槛(真实 AOT 指令能在 Unicorn 中执行且结果正确)已经落地。** B06 的语义身份(`Object.hash` 的提升版本)严格说仍是"常数逐条一致 + 调用点形态吻合"的强推断,名字绑定未验证。

## 运行方式

```
py -3.12 unicorn_poc/e16_elf_loader.py analysis/billd/lib/arm64-v8a/libapp.so \
    --profile flutter-aot-inspector/profiles/billd-arm64.json --out unicorn_poc/e16_out
py -3.12 unicorn_poc/e17_candidates.py analysis/billd/lib/arm64-v8a/libapp.so \
    --siglog analysis/billd_e10sig.log --out unicorn_poc/e17_out
```

依赖 `unicorn 2.1.4`、`capstone 5.0.7`(本机 `py -3.12` 已有)。现有 FAEE 真机链和 `faee_host_billd.c` 未改动。

## E16 结论:通过

| 验收项 | 结果 | 证据 |
|---|---|---|
| 每个 LOAD 段映射范围明确 | 通过 | 3 段:`[0x0,0x203d42)` R、`[0x210000,0x7c5440)` RX、`[0x7d0000,0x7d0090)` RW(文件内 vaddr) |
| 代码段和数据段内容一致 | 通过 | 三段全量逐字节比对一致 |
| 权限正确 | 通过 | 模拟指令写 RO/RX 被拦,写 RW 放行,从数据段取指被拦 |
| 能读取已确认的 AOT 指令 | 通过 | Isolate 指令区随机抽样 64 条与文件一致,4 条与 llvm-objdump 人工核对相同;PC 写入读回 64 处一致;单条纯整数指令步进 PC+4 |
| 重定位/外部依赖 | 无 | 无重定位段,无 `DT_NEEDED`、`DT_RELA`、`DT_INIT`,`p_memsz == p_filesz`(BSS 已在文件内) |

4 个快照导出符号地址与 Profile 一致。本文件是 ET_DYN,加载基址需满足 `p_align=0x10000`,默认用 `0x400000`。段间空隙不映射,越界访问会直接报错。

单指令步进只证明取指路径可用,**没有执行任何完整 Dart 函数**。

## E17 结论:候选已定,但名字与入口无法对应

### 一个与任务书前提不符的事实

现有 BilldDesk 真机资料**不含函数入口地址**。`billd_e10sig.log` 里 `名字@数字` 的数字是 Dart 的 owner 哈希,E10.1 阶段只输出名字和签名;带 `entry=0x…` 的 E9.3 日志全是 LocalSend 的。所以「已在真机确认真实入口」对 BilldDesk 不成立,E17 的入口全部来自静态分析。

另外,AOT 函数入口**没有对齐填充**:分支目标在 4/16/32/64 字节对齐上均匀分布。可靠的入口只有被 `bl` 直接调用的地址,共 12,467 个。

### Dart 3.10.8 arm64 寄存器约定(源码已核对)

来自 `runtime/vm/constants_arm64.h`(标签 3.10.8,副本在 `ref/vm_constants_arm64.h.3.10.8`),并与本样本机器码吻合(序言 `stp x29, x30, [x15, #-0x10]!`,尾部 `ldr x16, [x26, #imm]; br x16`)。

| 寄存器 | 含义 |
|---|---|
| x15 | Dart 栈指针 SP(x29 为 FP,x31 为 C++ 栈指针) |
| x26 | THR,当前线程 |
| x27 | PP,Object Pool |
| x22 | NULL_REG |
| x28 | HEAP_BITS |
| x21 | DISPATCH_TABLE_REG(AOT) |
| x24 | CODE_REG |
| x16 / x17 | TMP / TMP2 |

E18 构造现场时栈必须放在 **x15**,不是架构 `sp`。

### 分类统计(12,467 个入口)

| 类型 | 数量 |
|---|---|
| 有调用 | 9,604 |
| 叶子、用 Runtime 寄存器、ret | 2,784 |
| **叶子、不用 Runtime 寄存器、ret** | **63** |

63 个里 9 个完全不访存,20 个只读内存,16 个含 store,其余带栈帧。

### Tier B:入口和代码可证明,名字未知

| ID | 入口 | 指令 | 参数寄存器 | 读到的语义 | 调用点 |
|---|---|---|---|---|---|
| B06 | `0x37ed40` | 32 | x1, x2, x3 | `finish(combine(combine(x3, x1), x2))`,常数与 Dart `SystemHash` 完全一致,即 `Object.hash(a, b)` 的提升版本 | 2 |
| B07 | `0x37ec9c` | 41 | x1–x5 | 同上,3 个值 | 1 |
| B05 | `0x47c01c` | 6 | x1, x2 | `x1 <= x2 ? x2 : x1`,未装箱整数的 `max` | 1 |
| B01 | `0x692e84` | 2 | 无 | `mov x0, #2; ret`,返回 Smi 1 的常量 getter | 2 |
| B02 | `0x6ad1e0` | 2 | 无 | `mov x0, #8; ret`,返回 Smi 4 | 1 |

完整反汇编和调用点上下文在 `e17_out/e17_candidates.log`。

**建议 E18 首选 B06(`0x37ed40`)**:不访存、不调用、不碰任何 Runtime 寄存器、无栈帧,输入输出都是未装箱的 32 位整数,且语义已知,可以用 Python 独立算出期望值来核对。

调用点佐证:`0x59d070` 处是 `mov x3, #0; bl 0x37ed40`(种子 0,即 `Object.hash`);`0x378804` 处先 `sbfx x0, x1, #1, #0x1f` 把 Smi 去标签再作种子。

### Tier A:名字和签名已知,入口未知

来自 `billd_e10sig.log`,172 个闭包 function 中未混淆且参数 ≤2 的:`max`(2 参)、`identical`(2 参)、`identityHashCode`(1 参)、`main`(0 参)、`_uriBaseClosure`(0 参)等。

`max` 与 B05 语义相符,但**这只是猜测,没有证据**。

### 一个未解的调用约定问题

B05、B06、B07 三个函数读取的首个参数都在 **x1**,没有一个读 x0。x0 是接收者、被忽略的隐式参数还是别的,目前未验证。参数寄存器顺序需要读 SDK 调用约定源码或真机现场确认。

## 状态汇总

**已验证**
- `libapp.so` 能完整映射进 Unicorn,内容、权限、PC 均正确。
- Dart 3.10.8 的寄存器角色(源码 + 机器码)。
- 63 个无 Runtime 依赖的叶子函数的入口、范围、返回路径、依赖。
- B06/B07 的算法与 `SystemHash` 一致(常数逐条对应,调用点形态吻合)。

**未验证**
- 名字与入口的对应关系(Tier A 全部,B05 是否为 `max`)。
- 首个参数为何在 x1;参数是否全部未装箱。
- 任何 Dart 函数在 Unicorn 中的完整执行(属于 E18)。
- 真机与 Unicorn 的结果对照(设备不在线)。

**阻塞问题**
- 要把名字绑到入口,只有两条路:真机跑一次输出 `entry` 的阶段,或反序列化快照。前者需要设备,且不应改动 `faee_host.c`;后者工作量大。
- B06 这类函数在真实 App 里只被 `bl` 直接调用,不走 Closure,所以现有 Closure 扫描拿不到它的入口,真机对照需要用 Frida 在 `0x37ed40` 下断点。

## `ref/` 目录说明

`ref/vm_constants_arm64.h.3.10.8` 是 Dart SDK 源码(BSD 许可),用于核对寄存器约定。`ref/compiler_assembler_assembler_arm64.h.3.10.8` 是同次下载的汇编器头。其余 `*.3.10.8` / `.main` 文件是下载失败留下的 14 字节 404 占位,可删。

## E18 第二阶段(e18b–e18e):hash 家族全解码 + 全叶子执行覆盖

第一阶段的 B06 之后,又做了四轮深化(`e18b_deep.py` → `e18e_final.py`),把覆盖从 3 个函数扩到 45 个叶子函数,并把语义识别从人工猜常数改为差分自动对照。日志与 JSON 在 `e18b_out/`–`e18e_out/`。

### 收官结果(e18e,2026-12-03,差分 200 组/成员)

**hash 家族(SystemHash.hash2–hash20,19 个成员)全部识别,差分 200/200,参数槽位与 SDK 签名逐槽吻合**:

- 参数槽位 = `x1,x2,x3,x5,x6,x7` 之后接栈(`[x15+0x8]` 起向上),**seed 是最后一个参数**。这与 SDK `DartCallingConvention::kCpuRegistersForArgs[] = {R1, R2, R3, R5, R6, R7}`(`ref/vm_constants_arm64.h.3.10.8:638`)和 `internal.dart @3.10.8` 的 `hashN(v1..vN, seed)` 签名完全一致。
- **seed 与 v1 在差分上不可分**:`combine` 第一步是 `0x1fffffff & (hash + value)`,对两者对称。机器码上 seed 读自 x1/`[x15]`,日志按 SDK 签名取"seed=末位参数"为规范形式,其余等价候选(`x1` 及大参数量的 `[x15+0x0]`)在 JSON `equivalent_seeds` 里如实列出。
- 调用点三处独立佐证 seed 走末位参数寄存器:`0x378804`(`sbfx x0,x1… mov x3,x0; bl 0x37ed40`,seed→x3)、`0x378918`(seed→x5)、`0x378c1c`(seed→x7)。
- **x0/x4 不承载参数**:x0 未被任何家族成员读取;x4 是 ARGS_DESC_REG(`constants_arm64.h:152`)。第一阶段报告"参数寄存器 x1,x2,x3"未提 x5–x7 和栈传参,以本节为准。
- 成员间是参数个数递增的同构序列,常数与 `sdk/lib/internal/internal.dart @3.10.8` 逐条吻合。

**其余 26 个叶子**(行为测试 200 组,逐个标注失败原因):7 个 200/200 全过(`0x47c01c` 未装箱 max、`0x6450a0` 返回 `[x15]`、`0x692e84`/`0x6ad1e0`/`0x6ad7f4` Smi 常量 getter、`0x6b1fe0` 恒等、`0x7b7d74` bitLength);`0x3d6710` 90/200(部分输入触发对象字段解引用);其余 18 个全部需要真实 tagged 对象或带 store/栈帧,原因(访存异常/有store)逐条记录在 JSON `fail_reasons`,未宣称语义。

### 过程中的关键发现

| 轮次 | 发现 |
|---|---|
| e18b | 20 个只读内存叶子在受控 scratch 页上仅 1 个直接通过;hash 家族 0/24——后来查明是参数经过 **x15 栈** 而非纯寄存器 |
| e18c | 建立差分对照(含 seed 位置穷举);发现 hash 家族大参数量时值也走 `[x15+0x8…]` 栈槽 |
| e18d | 越界读取取证:栈读全部落在 `x15+0x0…0x70`,是合法栈传参不是误读;`x4` 不承载值 |
| e18e | 结构解码自动化:从机器码直接推导每个成员的参数槽位和值序,200 组随机差分全过 |

### 勘误(2026-12-03,针对本节第一版的三处错误)

1. ~~"seed 可以经 x1 传入"~~:combine 首步对称导致 seed=x1 与 seed=x3(末位参数)在差分上不可分;机器码 seed 实际读自 x1,**语义上** seed 是末位参数(见上面调用点证据)。
2. ~~"B06/B07 参数序 seed=x1、值=x3/x2"~~:按 SDK 签名规范形式应为 B06=`hash2(v1=x3,v2=x2,seed=x1)`。
3. ~~"24 组行为测试"~~:第一版 e18e 的 24 组只验证"能执行、无写、不触 Runtime 寄存器",没有与参考实现比对返回值;已改为 200 组逐值差分(与 Python 参考实现比对 x0),上面的 200/200 才是语义验证。

### 状态更新

**新增已验证**(相对第一阶段)
- SystemHash.hash2–hash20 共 19 个成员的语义与完整参数槽位(200 组随机差分逐值比对,非人工猜常数;槽位与 SDK `kCpuRegistersForArgs` 及 `hashN(v1..vN, seed)` 签名逐槽吻合)。
- 栈传参规律:寄存器参数用尽后从 `[x15+0x8]` 向上排布,seed 为最后一个参数。
- x0(接收者槽)与 x4(ARGS_DESC_REG)不承载参数。
- 45 个叶子函数全部可在 Unicorn 中独立执行;7 个纯计算叶子 200/200 全过,其余失败原因逐条归档。

## E19:最小 tagged 堆 —— 对象布局模型成立,真实 VM 分配 stub 跑通(2026-12-03)

`unicorn_poc/e19_heap.py`,17/17 全过,日志/JSON 在 `e19_out/`。语义模型全部从反汇编直译,期望值由 Python 独立计算;发现不符时逐条查明,最终**所有不符都是 harness/模型错,被测机器码无一例错**。

### 对象布局(arm64,压缩指针,实测确立)

`tagged = untag + 1`;header 8 字节:`untag+0` tags(32 位)、`untag+4` hash 缓存(32 位);首字段 `untag+8`(即 tagged+7)、第二字段 `untag+12`;OneByteString:长度 Smi32 在 `untag+8`,数据从 `untag+16` 起。

### 验证内容

| 项 | 结果 |
|---|---|
| 字段加载 0x6be3d0(untag+8)/0x79e914(untag+12) | 20 组随机全过 |
| 0x3d6710 单字符转换(0x41..0x5A→+0x20) | Smi 49 组 + 堆对象 9 组全过;`sbfx x2,x1,#1,#0x1f` 是 **31 位**符号扩展(取 Smi 低 31 位),首版模型按 32 位算错被差分抓出 |
| 0x7a1514 String.hashCode | 首算 + `ldxr/stxr` 原子写 header hash 缓存 + 二次命中缓存(改数据验证不重算)全过 |
| 0x400814 计数器递增 | 写回新值、**返回旧值**,含 2^64 回绕 |
| 0x24fc5c 压缩指针写入 | `orr x3,x2,#1` 把未标签地址打成 tagged 再 `stur`,返回旧字段 |
| 0x514ffc 带栈帧函数 | `stp/ldp` 走 x15,(v-clamp)~/1000 有符号截断除,8 组含 2^63 边界 |
| **0x6d35e0 真实 VM 分配 stub** | **快路径逐字节一致**:从 THR+0x60 读 (top,end),bump 0x10 字节,header=`0x0115f11c` 写入,body 用压缩 null 填充,返回 top+1;慢路径:预留不足 → `br [THR+0x230]`,top 不动 |

### 结构性发现(执行链路的地基清单)

全快照 12,467 个入口中,**所有非叶子函数至少依赖 THR**(序言栈溢出检查 `ldr xN,[x26,#off]; cmp x15`),绝大多数还要 PP(x27)/NULL(x22)/HEAP_BITS(x28),常见 megamorphic 调用走 x21 dispatch 表(`blr [x21+cid*8+imm]`)。E19.6 证明 THR 最小模型(两个槽位 + 一个跳板)即可让真实 VM 机器码工作,但普通 Dart 函数还需要 PP 数组与 dispatch 表,这是下一实验(E20)的范围。

### 状态更新

**新增已验证**(相对 E18)
- arm64 tagged 对象布局最小模型;7 个依赖对象/栈帧的叶子函数语义差分全过。
- 真实 VM 分配 stub 的快/慢路径(首个"非叶子" VM 机器码)。
- 31 位 sbfx 的 Smi 解码宽度、`String.hashCode` 的 header 缓存机制。

**仍未验证**
- Dart 名字绑定(需真机 Frida 或快照反序列化)。
- 需要 PP/dispatch 的普通 Dart 函数(E20:构造 Object Pool 最小模型)。
- 真机与 Unicorn 结果对照(设备不在线)。


## E20 真机取证:Closure 名字↔入口绑定首次落地(2026-12-03)

背景:E19 收官时"名字绑定"被列为未验证,需要真机 Frida 或快照反序列化。本轮发现**不用 Frida**——FAEE 现成的 `e9closure` stage(自己 dlopen so 起 isolate,只读扫堆找 cid=57 Closure)即可直接输出名字与入口。设备 SM02G40619126048 在线、BilldDesk 已装、Android 16。

### 真机名字↔入口绑定(fn 为对象内 function id,entry 为绝对地址,vaddr = entry − bias(app))

| 名字 | fn | vaddr | 取样 |
|---|---|---|---|
| max | 00384141 | 0x2c54f0 | 4 次(fn 恒定,bias 各异,vaddr 一致) |
| identical | 0038af41 | 0x336680 | 1 次 |
| main | 003d1ac1 | 0x6ba69c | 1 次, lib=Rbi |
| identityHashCode | 00374b01 | 0x23e0d8 | 1 次 |

### 关键证伪:静态入口猜测被真机推翻

E17 曾把 Tier B 的 `0x47c01c`(未装箱 max,6 条指令)猜成名字 `max`,明确标注"只是猜测,没有证据"。真机 `max` 的入口是 `0x2c54f0`,**两者不同**——静态猜测被证伪。`0x47c01c` 是一个行为像 max 的未装箱整数比较函数,但它不是 Dart 层叫 `max` 的那个 Closure。这说明 E18/E19 对叶子函数的语义判断(行为层)成立,但**名字绑定必须靠真机,不能靠机器码形态猜**。

### e9invoke 真实调用的能力边界

用 `e9invoke max n:2 i:5 i:3` 真调 Closure,报 `type 'int' is not a subtype of type 'double'`。原因:该 `max` 闭包是 `double` 实例化的(dart:core 的 `num max<T extends num>` 被 AOT 特化),而 `e9invoke` 只支持 `i:`/`b:`/`s:` 三种参数,**没有 double 构造**。这是工具链的真实缺口,不是 bug——记录为待补能力。

### 状态更新

**新增已验证**
- Closure 名字↔入口绑定(4 个),用现成 stage、不写新代码、不改 faee_host.c 基线。
- 静态语义识别 ≠ 名字绑定;前者可由 Unicorn+差分完成,后者必须真机取证。

**仍未验证**
- hash 家族(B06 0x37ed40 等)的名字绑定:它们被 `bl` 直接调用、不走 Closure,`e9closure` 扫不到,仍需 Frida 下断点或快照反序列化。
- Unicorn 与真机的逐值对照:max 因 double 参数受阻;需要给 e9invoke 加 double 支持,或改用支持未装箱整数的入口。


## E20 逐值对照:Unicorn vs 真机 AOT(2026-12-03)—— 地基验证完成

**结论:14/14 逐值一致。** E18 的叶子函数结论从"只跟 Python 参考实现差分过"升级为"跟真机 AOT 执行结果对照过"。这是 Unicorn PoC 路线第一次拿到真机证据。

### 方法(不改基线、不改项目变体、不需要 Frida/root)

- 从 `faee_host_billd.c` 派生独立实验 probe `unicorn_poc/native_probe/faee_probe.c`,只加一个 `e20raw` stage:给定 libapp.so 内 vaddr + 0..3 个整数参数,用 C 函数指针直接调到 `g_bias_app + vaddr`,打印 x0 返回值。Dart AOT arm64 约定 x0=隐式 context、x1/x2/x3=参数、x0=返回;只对 E18 已证实的纯叶子函数(不访存/不调用/无栈帧)使用。
- 输入取自 `e18_out/e18_report.json` 的**完全相同**测试向量,真机与 Unicorn 逐值比较。
- 设备 SM02G40619126048,Android 16,BilldDesk v0.659.0。probe 交叉编译后 push 到 `/data/local/tmp/faee_billd/`。

### 对照结果(逐值)

| 函数 | 入口 | 组数 | Unicorn = 真机 |
|---|---|---|---|
| B05 未装箱 max | `0x47c01c` | 6(含 INT64_MIN/MAX、-5/5、0/0) | 全部一致 |
| B06 hash2 | `0x37ed40` | 7(含 32 位边界、非零 seed) | 全部一致 |
| B01 Smi 常量 | `0x692e84` | 1 | 一致 |

典型值:B06(1,2,0)=0x58c89f8、B06(0xffffffff,0xffffffff,0xffffffff)=0xb303cb、B05(INT64_MIN,INT64_MAX)=0x7fffffffffffffff。JSON 明细:`e20_out/e20_crosscheck.json`。

### 意义与边界

- **意义**:此前 45 个叶子函数 / hash 家族 200/200 的可信度只建立在"Python 参考实现正确的前提下"。现在三个代表函数在真机 AOT 上逐值一致,证明 Unicorn 执行模型(Dart SP=x15、x0 隐式 context、参数槽位、返回约定)对纯叶子函数是准确的。
- **边界**:这只覆盖**纯叶子**。B06 这类被 `bl` 调用、不走 Closure 的函数,名字绑定仍需 Frida 下断点或快照反序列化;"需要 PP/dispatch 的普通函数"(E20 原定目标)仍未验证;double 参数实例化函数(max Closure)的逐值对照仍受 `e9invoke` 不支持 double 限制。
- 一个操作坑:adb push 覆盖 ELF 会丢执行位,必须随后 `chmod +x`,否则全部静默失败(输出 Permission denied,解析不到结果)。


## E20 执行链路三大地基:THR + PP + dispatch 全部最小模型成立(2026-12-03)

E18(纯叶子)、E19(tagged 堆 + THR)之后,补齐剩余两块 Runtime 地基。**三项独立验证全过**,证明真实 Dart AOT 机器码在 Unicorn 里能走完"栈检查 → PP 常量加载 → dispatch 多态调用"的完整链路,不需重建整个 Dart VM。

### A. 最小 Object Pool 模型(`e20_object_pool.py`,56/56)

- **突破口**:`0x2bde10`(3 指令 `add x0,x27,#0x1c,lsl#12; ldr x0,[x0,#0xa8]; ret`)——从 E17 的 1403 个"函数体用 x27、不用 dispatch、短小"候选里选的最短 PP getter。
- **模型**:PP(x27) = 一段普通可读内存(0x24000000),按 `imm+off` 放 64 位值。设 x27 指向它,真实 PP getter 机器码逐值读出返回值。
- **结果**:4 个 PP getter × 12 个值(Smi/堆对象/NULL/边界/全 1)= 48/48;加上 `0x3f1eec` 的"PP→对象字段写入"路径 8/8,合计 56/56 全过。非目标 Runtime 寄存器哨兵未被改动,证明只用了 PP。
- **一个坑**:`x1` 是 tagged(`obj+1`),`stur [x1,#0xf]` 实际写 `untag+0x10`——首版 harness 读 `+0xf` 导致 8 组假失败,修正后全过。这是 E19 已确立的 tagged 偏移陷阱的同类,**被测机器码无一例错**。

### B. 最小 dispatch 模型(`e20_dispatch.py`,6/6)

- **目标**:`0x5dfbc0`(13 指令),标准 megamorphic 调用:序言栈检查 → `ldur x0,[x1,#-1]` 读对象 header → `ubfx x0,x0,#0xc,#0x14` 提取 cid → `add x30,x0,#0xd72` 算索引 → `ldr x30,[x21,x30,lsl#3]` 查 dispatch 表 → `blr x30`。
- **模型**:x21 = uint64* 表(0x26000000),表项放 mock 函数地址(`ret`);THR(x26)+0x48 放栈检查阈值 0;x1 传 tagged 对象,header bits[12..31]=cid。
- **结果**:6 个 cid 全覆盖,dispatch→blr→返回链路全部命中 mock,x0 正确返回 cid,6/6 全过。
- **一个坑**:Unicorn 的 `UC_HOOK_CODE = 4` 不是 1;首版硬编码 1 导致 hook 没触发(mock=False)但执行实际正确。

### C. 三大地基汇总

| 地基 | 寄存器 | 模型 | 验证 | 状态 |
|---|---|---|---|---|
| THR | x26 | 两槽 + 跳板 | E19.6 真实 VM 分配 stub | ✅ |
| PP | x27 | 可读内存 + 槽位 | E20 56/56 | ✅ |
| dispatch | x21 | uint64* 表 + 栈阈值 | E20b 6/6 | ✅ |

### 意义与边界

**意义**:之前"普通 Dart 函数需要 PP/dispatch,所以跑不动"这个障碍,现在证明**不需要重建 VM**——三块地基各用一段最小内存 + 正确的寄存器设置就能让真实机器码跑起来。从叶子函数走向真实业务函数的执行链路已经打通到"地基层"。

**仍未验证**(下一阶段):
- dispatch 表项和 PP 槽位的**真实内容来源**:目前是手工放置,真实值要从 AOT 快照的对象池反序列化出来(这是真正的重活)。
- 带真实调用的函数(9604 个"有调用"函数)端到端:地基齐了,但需要把被调用函数也映射到 Unicorn 内存并正确设置参数。
- Dart 名字绑定(Closure 真机已拿 4 个,但静态入口↔名字仍未全解)。
- double 实例化函数的真机逐值对照(e9invoke 不支持 double)。

### D. 端到端"有调用"函数的现实边界(2026-12-03 追加)

尝试把地基串起来跑真实的"有调用"函数,扫描结果:调用已知可执行叶子(PP getter/hash2/max/ident/bitlen)的 caller 共 5 个,但**最小 59 指令、最大 2039 指令**,且都依赖完整对象图(x21/x26/x27/x28 + 多级 PP 槽位)。它们不是"地基没齐"跑不动,而是需要**快照对象池的真实内容**——PP 槽位里放什么、dispatch 表项指向谁,目前是手工构造的合法值,真实值必须从 AOT 快照反序列化。

这是下一阶段的真正重活(快照对象池反序列化),不是靠再造一个小模型能绕过的:伪造 slot 内容等于伪造对象,违反项目"不伪造"纪律。所以本阶段诚实收口在"三大地基成立",不宣称普通 Dart 函数端到端已通。


### E. hash 家族真机对照扩展:hash3 通过,hash4/5 暴露 probe 局限(2026-12-03)

把真机 e20raw 对照从 hash2 扩到 hash3/4/5。发现一个**真实的调用约定知识**:Dart AOT hash 家族参数槽**跳过 x4**——`hash2=x1,x2,x3`、`hash3=x1,x2,x3,x5`、`hash4=x1,x2,x3,x5,x6`、`hash5=x1,x2,x3,x5,x6,x7`(E18e 实测)。

- **hash3**(`0x37ec9c`):修正槽位后 5/5 与 Unicorn 逐值一致。连同之前 hash2=7/7,hash2+hash3 共 12/12 通过。
- **hash4/5**(`0x37ebd4`/`0x37eae8`):首版 0/10。根因是 probe 用 C 函数指针调用,编译器按 C ABI 把第 4、5 个参数放回 x4、x5,覆盖了内联汇编预置的 x5/x6。
- **修正**:加 `e20hash` stage——纯汇编 trampoline 手工把 6 个参数写进 x1,x2,x3,x5,x6,x7 再 `blr`,绕过 C ABI。修正后 **hash3/4/5 共 15/15 全过**。
- 首版全 0/15 是槽位错(按 x1,x2,x3,x4 连续传),修正 x4 跳过后 hash3 立刻全过;再修 trampoline 后 hash4/5 也全过——两次诊断都被结果证实。

**真机逐值对照累计 29/29 全过**:hash2(7) + hash3(5) + hash4(5) + hash5(5) + max(6) + B01(1)。覆盖 E18 核心成果的整个纯寄存器 hash 家族(2~5 参)。明细 `e20_out/e20_hash_native.json`、`e20_crosscheck.json`。

## E21:真机 dump → 离线 decode 可读对象(2026-12-03)

最小闭环的第三段("decode 成可读对象")落地。**3/3 PASS**。

- **真机侧**:`faee_probe` 新增 `e21dump` stage,在真实 isolate 里用官方 Dart API 创建 OneByteString,只读 dump `tagged/untagged/hb/cid` + 8 个 32 位 slots,并打印 `Dart_StringToCString` 的结果作为 truth。未构造 fake handle、未改 VM 元数据。
- **离线侧**:`e21_dump_decode.py` 不调用 Dart API、不读 C 侧解码值,只按 AOT 布局独立还原:cid=(slot0>>12)&0xFFFFF(=94)、length=slot2>>1、data=slot4.. 小端取 length 字节。
- **对照**:`FAEE-E21-object` 与 `second-probe-42` 两组,cid/length/value/tagged 关系全部命中 truth;JSON 见 `e21_out/e21_report.json`。
- **边界**:这是"真机 dump → 离线 decode"闭环,不是完整快照反序列化;目前解 OneByteString(cid=94)与 TwoByteString(cid=95)。E19/E20 已分别证明 THR/PP/dispatch 的 Unicorn 执行地基,两者拼起来才构成用户建议的"先 dump 后模拟"最小闭环。

### E22:三段全通(2026-12-03)

`e22_pipeline.py` 把 E21 真机 dump 的对象 slots 原样重定位到 Unicorn HEAP,写入 PP 槽,让真实 PP getter `0x2bde10` 在 Unicorn 里读出 tagged 对象(x0 命中),再 decode 回字符串并与真机 truth 比对。**3/3 PASS**。这是"真机 dump → Unicorn 真实机器码 → 可读对象"首次端到端串联。对象必须重定位到沙箱地址,且当前只解 OneByteString;它证明的是闭环可行,不是通用快照反序列化已完成。明细 `e22_out/e22_report.json`。

类型扩展:第三组 `中文-unicode-42` 命中 TwoByteString(cid=95),按 UTF-16LE 解码后与真机 truth 逐字节一致;E21 与 E22 均 3/3 PASS。注意 `Dart_StringToCString` 返回 UTF-8 字节数(17),不等于 Dart length(13 code units),比对以 value 为准。

## E23:带调用链的真实函数端到端执行 + 断点调试(2026-12-03)

NORTH_STAR 第一阶段两个缺口(端到端执行、断点查看)首次同时命中。**7/7 PASS**。

- **目标**:`identityHashCode`,真机 `e9closure` 确认入口 `0x23e0d8`(非静态猜测)。调用链全部是 libapp.so 真实机器码:`stp x29,x30,[x15,#-0x10]!` 建帧 → THR `x26+0x48` 栈阈值检查 → `bl 0x23e080` → 内层读对象 header 提取 cid(`ubfx #0xc,#0x14`)→ `add x30,x0,#0x592c` 算 dispatch 索引 → `ldr x30,[x21,x30,lsl#3]` 查表 → `blr x30` → `mov x15,x29; ldp; ret` 两层返回。
- **输入**:E21 真机 dump 的 OneByteString(cid=94,`FAEE-E21-object`),slots 原样重定位到沙箱 HEAP,通过栈帧 `[x29,#0x10]` 传参(不是 x1)。
- **运行时**:串起 E19/E20 三块地基——THR(x26,栈阈值)、dispatch 表(x21)、对象 header cid、PP(x27)、NULL_REG(x22)。
- **断点调试**:6 个 `UC_HOOK_CODE` 断点记录寄存器快照,含实参槽 `[x29+0x10]` 的读取验证。快照证实调用链每一跳:`x0` 从哨兵 → `0x5e`(cid=94)→ `0x2`(返回值);`x30` 从 `0x598a`(索引)→ `0xa92e84`(目标地址)。这是"能看内部状态"的直接证据。
- **期望值独立验证**:dispatch 表项为 `0x692e84`(`mov x0,#2; ret`),返回 2 由反汇编独立得出,不依赖被测机器码。

**严格边界(不可夸大)**:`identityHashCode` 是 core 函数,本实验验证的是"带调用链的真实 AOT 函数端到端执行机制",不是 App 私有业务函数的真实语义;dispatch 表项是我选用的验证桩,并非 `identityHashCode` 对 cid=94 真实会调用的 hash 实现,返回值 2 只证明调用链完整;真实 dispatch 表内容需快照反序列化;断点看 ARM64 寄存器非 Dart 变量;设备当前离线,输入对象来自已保存的 E21 dump。明细 `e23_out/e23_report.json`,脚本 `e23_e2e.py`。

## P0 / P1 / P2 / P3 工程化推进（2026-12-03 21:13）

按 `flutter-aot-inspector/docs/ROADMAP.md` 的 8 阶段 58 项任务，启动 P0 并同步推进不依赖设备的 P1–P3 基础能力。

- **P0 交付**：`flutter-aot-inspector/target_function.json`（脚本 `p0_target_analysis.py`）。选定 `main`（BilldDesk 自有库 Rbi，真机 `e9closure` 绑定 `fn003d1ac1@0x6ba69c`），记录 wrapper 9 指令 / body 803 指令 / 3,212 字节、38 个 PP 偏移、3 个 THR 偏移、58 个调用目标、1 处 dispatch 读表；离线静态口径，`status=completed_static_only`。
- **P1 交付**：`fae_engine.py` 将 E16/E19/E20/E21/E22/E23 地基收拢为 `AotLoader` / `RuntimeContext` / `Debugger` / `ObjectViewer` 四个模块，不重建模拟器。
- **P3 交付**：`p3_debugger.py` 7/7——条件断点（命中/不命中）、逐指令 Trace、bl/blr 调用记录、改寄存器后继续、暂停/继续/重置可复用；Dart String（cid 94/95）对象查看已可用。仍是 ARM64 机器码级，不映射 Dart 变量。
- **P4 部分交付**：`p4_crossapp_loader.py` 在 LocalSend v1.19.0 的 `libapp.so` 上验证 3 个 PT_LOAD 段逐字节一致、Dart snapshot 符号可解析；无真机入口绑定，不执行函数。
- **P7 部分交付**：`p7_repeat.py` 4/4——三组 E21 真机对象（含中文 TwoByteString cid=95）改参数重复调用、save/restore 上下文后再跑；对象查看器逐值一致。中文 cid 必须按实际 cid 计算 dispatch 索引（94+0x592c 不适用）。dispatch 仍是验证桩，不证明业务语义。
- **引擎自测 5/5**（`fae_engine_out/engine_selftest.json`）：identityHashCode 三断点命中、单步推进、返回 PARK、x0=2、对象查看器还原 `FAEE-E21-object`。
- **P2 包装层验证 7/7**（`p1_p2_out/p1_p2_report.json`）：用真机绑定的 `main@0x6ba69c` 实际执行 wrapper，入口/body/返回后三断点、单步、无错误、返回值带回。

**严格边界**：`main` body `0x7bf780` 被替换为 `mov x0,#2; ret` 验证桩，只验证包装层调用链，不是 body 业务语义；PP/dispatch 表由沙箱显式构造；设备离线，未与真机结果对照。真实业务函数语义执行仍依赖真机快照与新 e9closure 绑定。

## E24 —— App 私有业务函数真实语义端到端（M1 达成，2026-12-03 22:20）

**新设备**（小米 nabu / 792884ac / Android 11 API 30，旧设备是 API 36）上线，完成真机取证 + 端到端闭环。这解决了上面"真实业务函数语义执行仍依赖真机快照与新 e9closure 绑定"的缺口。

1. **环境实证**：部署 host + so 到新设备，`e3` 冒烟全通（Dart_Initialize 指纹校验、CreateIsolateGroup、runnable、RootLibrary=Rbi）——profile 的 so 内部偏移跨设备通用，与 API 版本无关。
2. **e9closure 取证**：529 实例 / 172 去重 / 0 SEGV。`main=fn003d1ac1@0x6ba69c` 与旧设备逐字一致；筛出 App 私有库 `pri` 的小函数 **`ddg`（fn=00398381，入口 0x3d66c8，值参数 1、无 named）**。
3. **真机 truth**：`e9invoke ddg n:1 i:<v>` 18 组逐值验证。静态反汇编 inner `0x3d6710` 独立得出语义是 **ASCII 大写转小写**（`cmp #0x41/#0x5a`，`A<=x<=Z` 时 `x+=0x20`），真机逐值完全吻合：`ddg(65)=97(A→a)`、`ddg(90)=122(Z→z)`、小写与非字母不变、负数与大整数保持。
4. **E24 端到端**：脚本 `e24_business_e2e.py` 在 Unicorn 里执行 `ddg` + inner `0x3d6710` 的**真实机器码**（非验证桩），Sm i 编解码参数/返回（`x1=value<<1` 传入，`x0=result<<1` 解码），每轮独立 Unicorn 实例。**18/18 与真机逐值一致**，断点快照记录 entry/inner 两处内部寄存器（`smi_arg` 正确解析）。报告 `e24_out/e24_report.json`。

**这是第一个"App 私有业务函数 + 真实语义 + 真机逐值对照"三合一的 M1 里程碑**，比 E23（core 函数 identityHashCode + 验证桩 dispatch 表项，只证明调用链）实质性更强。

**边界**：`ddg` 是纯整数函数（Smi 编解码），不依赖 PP/dispatch/对象池；boxing 路径 `0x7ba44c`（堆分配返回）小整数未走到；带复杂对象参数、依赖真实对象池的函数（`main` body 803 指令）仍未端到端执行。证据日志：`analysis/new_device/`（e3_smoke / e9closure / e10sig / e9invoke_trials / ddg_truth / ddg_letters）。

## E25 —— 真机对象池/分发表/THR 快照反序列化（2026-12-03 22:47）

E24 的 `ddg` 是纯整数函数，不依赖 PP/dispatch。M1 之后剩下的核心缺口是：普通 Dart 函数依赖的 `x27`/`x21`/`x26` 三张表此前都是手工构造，真实内容没有进沙箱。E25 完成整块快照抓取与同地址重放，**9/9 PASS**。

### 真机侧

`faee_probe` 新增 `e25snap` stage：

```bash
/data/local/tmp/faee_billd/faee_probe /data/local/tmp/faee_billd e25snap ddg
```

- 在 `ddg@0x3d66c8` 入口写 `brk #0`（`0xd4200000`），`SIGTRAP` handler 从 `ucontext` 读取 `x21/x26/x27/sp`，随后恢复原指令。
- 调用 `Dart_InvokeClosure` 触发真实执行现场，未使用 Frida/root/ptrace，未改 VM 元数据。
- 写出：`e25_pp.bin`（0x20000）、`e25_dispatch.bin`（0x20000）、`e25_thr.bin`（0x200）、`e25_meta.txt`。

元数据关键值：`bias_app=0x70e5644000`、`heap_base=0x6f00000000`、`x27=0x6f00580080`、`x21=0x716c95c600`、`x26=0x716c8c2000`。

### 离线侧

`unicorn_poc/e25_snapshot.py` 用 meta 里的真机 `bias_app` **同地址加载** `libapp.so`，把三块快照写回真机 untag 地址。因此 dispatch 表里的绝对代码地址与 PP 中的 tagged 指针都不需要重定位。

关键实现修正：

1. 新增 `load_native()`：只要求 4KB 页对齐。真机 `bias_app=0x70e5644000` 对 `0x10000` 取模是 `0x4000`，原 `e16.load()` 的 64KB 对齐断言不适用。
2. `PARK` 从 `0x10001000` 移到 `0x10020000`，避免与栈映射重叠。
3. 补 `HEAP` 映射（`heap_base..heap_base+0x200000`），dispatch 用例才能构造 tagged 对象。
4. `THR+0x48` 必须写 `0` 才能走快路径。若沿用快照里的 `0xffffffffffffffff`，`cmp x15,x16; b.ls cold` 恒成立，根本到不了 `blr`。

### 结果

| 验证 | 结果 |
|---|---|
| schema / 快照大小 / 覆盖检查 | 4/4 |
| PP、dispatch、THR 内存逐字节一致 | 3/3 |
| 4 个真实 PP getter 读真实快照槽 | 4/4 |
| 3 个真实 dispatch 表项命中 `blr` 目标 | 3/3 |

PP getter 逐值：`0x2bde10→0x6f00466531`、`0x2eeb48→0x6f001bcdc1`、`0x65ecf8→0x6f0045cfc1`、`0x6609f0→0x6f004605a1`，全部与快照槽原值一致。

dispatch 逐值：`cid=0x00/0x5e/0x64` 分别命中 `0x70e5dfecbc`、`0x70e5df1db0`、`0x70e5c5ec74`，与快照表项逐项一致。

报告与日志：`e25_out/e25_report.json`、`e25_out/e25.log`、脚本 `e25_snapshot.py`。

### 意义与边界

- **意义**：真实 isolate 现场的 PP/dispatch/THR 表体已经进入 Unicorn，并由真实 libapp.so 机器码读出真实值。E20/E23/P7 的“手工表/验证桩”限制，在这三张表本体上已经被消除。
- **边界**：快照来自单设备单次 isolate；PP 中被 tagged 指针引用的堆对象没有整体 dump，未做对象级重定位；dispatch 验证只到 `blr` 命中真实表项，未展开目标函数体；`THR+0x48` 在验证时写 0 以走快路径，其余 THR 字段原样来自快照。
- **下一步**：补 PP 指向的堆对象引用图，挑战带对象参数、依赖真实 PP/dispatch 的复杂函数（如 `main` body `0x7bf780`）。

## E26 —— PP 指向的堆对象引用图（2026-12-03 23:02）

E25 把三张表本体搬进沙箱，但 PP 槽里的 tagged 指针仍只是裸地址。E26 补齐这些指针直接指向的真实 Dart 堆对象，使 PP getter 返回值能解析到完整对象体。离线回放 **7/7 PASS**。

### 真机侧

`faee_probe` 复用 E25 的 `brk #0` + `SIGTRAP`/`ucontext` 现场捕获，新增 `e26graph` stage。捕获后遍历 0x20000 字节 PP 的 16384 个槽：

- 识别 tagged 堆指针（最低位为 1、落在 `heap_base..heap_base+0x100000000`）；
- 去 tag 后按地址去重，跳过不可读页；
- 读对象头：Dart 3.10.8 arm64 compressed pointer 下，`size_tag = (tags >> 8) & 0xF`，对象大小 = `size_tag * 16`；`cid = (tags >> 12) & 0xFFFFF`，与 E21 一致；
- `size_tag=0` 的变长对象：OneByteString(cid=94)/TwoByteString(cid=95) 按 `length` 字段推算大小，其余落 0x100 fallback 窗口并标记不完整。

写出 `e26_objects.bin`（每条 40 字节定长头 + 对象原始内存）、`e26_index.tsv`、`e26_meta.txt`。本次设备 `792884ac` 结果：PP tagged 槽 15313、去重可读对象 15267、实际 dump 9200 个对象、457680 字节；其中 25 个字符串按长度推算、6 个走 fallback 窗口。

### 离线侧

`unicorn_poc/e26_graph_replay.py`：

- 读取 E25 的 PP/dispatch/THR 快照和 E26 对象图；
- 用真机 `bias_app=0x7b4f549000` 同地址加载 `libapp.so`；
- 一次性映射 `heap_base=0x7a00000000` 到 `max_end=0x7a0062f3e0`（约 6.2 MB），把 9200 个对象按真机 untag 地址原样写回；
- 再写回 PP、dispatch、THR，保证表内绝对地址和 tagged 指针无需重定位。

### 结果

| 验证 | 结果 |
|---|---|
| schema / meta 一致 / 对象记录解析完整 | 3/3 |
| 9200 个对象逐字节一致 | 1/1 |
| PP 中 15267 个 heap tagged 槽全部解析到对象图 | 1/1 |
| 4 个真实 PP getter 返回值解析到真实对象体 | 1/1 |
| 3 个真实 dispatch 表项命中回归 | 1/1 |

PP getter 解析结果：

- `0x2bde10 → 0x7a00466531`，对象 `0x7a00466530`，cid 4581，32 字节；
- `0x2eeb48 → 0x7a001bcdc1`，cid 95（TwoByteString），32 字节；
- `0x65ecf8 → 0x7a0045cfc1`，cid 2153，32 字节；
- `0x6609f0 → 0x7a004605a1`，cid 3665，48 字节。

报告与日志：`e26_out/e26_report.json`、`e26_out/e26_replay.log`、`e26_out/e26graph.log`、脚本 `e26_graph_replay.py`。

### 意义与边界

- **意义**：PP 槽不再只是裸地址；真实 isolate 中的对象体已进入沙箱，并且由真实 PP getter 机器码返回的值可以直接落到对象图里的真实对象。
- **边界**：这是 PP 直接引用的一跳图（one-hop），未沿对象字段做传递闭包；6 个非字符串变长对象只有 0x100 fallback 窗口；25 个变长字符串按长度推算；dispatch 仍只验证到 `blr` 命中真实表项；所有对象按真机地址原样回写，未做跨设备重定位。
### E27 —— main body 卡点定位（2026-12-04，设备离线，仅离线侧）

- 用 E25/E26 真实快照驱动 `main` body `0x7bf780`，仅 15 条指令即 `UC_ERR_FETCH_UNMAPPED`：`bl 0x6c32a8` → `ldr x30,[x26,#0x610]` → `blr x30`，THR 快照只有 0x200 字节，`x26+0x610` 读到 0 后跳飞。
- 静态闭包 `e27_thr_closure.py`（3 层 / 277 函数 / 30107 指令）：THR 偏移 42 个（max 0x718）、PP 偏移 491 个（max 0x7c38）、126 函数含 blr/br。结论：PP 覆盖足够，**唯一硬缺口是 THR 需从 0x200 扩到 ≥0x720**。
- 探针 `faee_probe.c` 已将 THR dump 0x200 → 0x800，待设备在线重取快照验证。本轮不伪造数据，`main` body 端到端仍为待验证状态。
- 产物：`e27_out/e27_report.json`、`e27_out/e27_closure.json`、`e27_probe.log`。

### E28 —— 对象字段引用传递闭包（2026-12-04，设备离线，仅离线侧）

- 扫描 E26 的 9200 个对象中 5662 个非字符串对象的字段槽，得 408 次 tagged heap 引用 / 29 个唯一目标：按引用次数 161 次指向已 dump、247 次缺口（39.46%）；按唯一目标 5 已解析 / 24 缺口。24 个缺口对象全部落在已映射 heap（内存为 0，不伪造）。已 dump 对象 BFS 可达闭包 9200/9200（全连通）。
- 结论：缺口集中在 24 个被反复共享的 runtime 对象，不是大规模缺失；补 dump 清单见 `e28_out/e28_report.json`。
- 探针 `faee_probe.c` 的 `dump_pp_object_graph` 已扩展 BFS 字段引用闭包（含 `e28_infer_size` 统一大小规则、`closure_added` 统计），设备上线后一次 e26graph 即可连同缺口对象一起 dump。交叉编译通过，未真机验证。
- 产物：`e28_out/e28_report.json`、脚本 `e28_object_closure.py`。

### E29/E30 —— 真机快照现场端到端驱动业务函数（2026-12-04，设备在线）

- 设备重跑 e26graph（THR 0x800 + BFS 闭包）：THR 0x200→0x800，`THR+0x610` 从 0 变为真实函数地址 app+0x71d1d4；BFS 闭包新增 24 对象（9200→9224）。新快照 `e29_out/fresh_snap/`。
- E27 复验：main body 从 15→38 指令，越过 0x610 卡点；新卡点 `0x6f006803a8` 是分配器在 dump 范围外新分配对象（运行时分配问题，非快照缺失）。
- E28 复验：BFS 修复实证成功——对象字段引用缺口 24→0，408/408 全解析，可达闭包 9224/9224。
- **E30 里程碑**：`e30_snapshot_business_e2e.py` 把真机 E25/E26 完整现场（PP/dispatch/THR/对象图/同地址 bias）原样搬进 Unicorn，调用 ddg wrapper 与真机 truth **18/18 逐值一致**。相比 E24 手工环境，证明真机 dump 快照不只是字节一致，而是**语义可用**。报告 `e29_out/e30_report.json`。
- 边界：真机快照现场端到端只在 ddg 完成；main body 卡运行时分配；dispatch 目标体未展开。

### E31 —— main body 逐层补快照（2026-12-04，设备在线）

- 真机探针抓全 31 个寄存器，并 dump `THR+0x670` / 类表 / `THR+0x78` 三块 native 结构；回放时为 tagged 指针同时映射 `0xb4` 别名（Unicorn 不模拟 TBI）。
- E26 BFS 补扫 cid=7/11 对象的 32-bit 压缩堆指针：由于 tagged x2，真正偏移是对象基址 +0x14；对象 9224→14594，补上 Code 对象。
- E27 新增 16MB 堆增长空间、`--libflutter` 同地址加载，修复 `load_native()` 多 SO 映射丢失；x28 归一化到 `heap_base>>32`。
- main body 执行从 38 → 51 → 52 → 60 → 71 → 72 → 181 → **191 条指令**；当前卡在 libflutter VM runtime 读 `0x28`（空指针+偏移）。x28 归一化是推断项，需在 main body 入口抓寄存器确认。
- 回归：新快照上 E25 9/9、E26 7/7、E30 18/18 全过。产物 `e31_out/fresh_snap/`、`e31_report.json`。

### E32 —— TLS 与 libflutter 运行时全局闭包（2026-12-04，设备在线）

- x28 推断已由真机寄存器确认：`full_x28=0x80000006f = 0x800000000 | (heap_base>>32)`。
- 抓 `tpidr_el0`、dump TLS 页，并在回放设置 `UC_ARM64_REG_TPIDR_EL0`：191→313 指令。
- dump libflutter 两段运行时 RW PT_LOAD，用真机初始化后的全局量覆盖静态 `.bss`；补全局 tagged 指针与 `Isolate+0x20` 目标：313→431→453 指令。
- 自动扫描 libflutter RW 段里的 `0xb4` tagged native 指针闭包（本次 29 个），逐页映射 untag/tagged 别名：453→603 指令。
- 当前卡在 `libflutter+0x8D9CEC` 的 `ldur w9,[x9,#0x1b]`（`x9=0`），已进入 Dart 对象类型/字段路径，不再是简单页缺失；需真机 main body truth 对照确认参数和对象布局。
- 回归：E25 9/9、E26 7/7、E30 18/18。产物 `e31_out/fresh_snap/` 与 `e31_report.json`。

- **下一步**：抓 main body 入口真机寄存器/返回值 truth → 核对对象布局与调用参数 → 继续推进 main body → 展开 dispatch 目标函数体 → LocalSend 端到端。

### E33 —— main body 真机入口 truth 与栈对象缺口（2026-12-04，设备在线）

- Closure 的 Function 是 wrapper `0x6ba69c`，库字典 `main` 才是 body `0x7bf780`；`Dart_LookupLibrary` 已失效（库 URL 压成 `Rbi`），改从堆 Library + 字典定位。
- 复刻 E6 最小预处理（has_pragma、Code.checked entry、签名移植、字典填槽）后，`Dart_Invoke(Rbi, main, List(0))` 可在 body 下断并抓完整寄存器。
- 同进程完整快照 `e33_out/fresh_snap/`（14594 对象）回放仍为 603 指令；卡点真机 `x9=0x7d00390441`，回放 `x9=0`。
- 差分定位到 `libflutter+0x8D9CDC: ldr x9,[x0,#8]`，`x0` 是 `bl 0x88df10` 返回的栈对象；回放未重建真实栈，导致字段为 0。x28 完整值不是根因。
- 回归：E25 9/9、E26 7/7、E30 18/18。下一步补 body 入口栈窗口快照与回放重建。

### E34 —— 卡点现场精确恢复：栈/堆对象窗口 dump + 离线回放（2026-12-04，设备在线）

- 探测性注入验证 E33 根因：在 `0x8D9CDC` 写回真机 `[x0+8]` 只推进 603→648 即在下一个 VM 字段停下，逐字段注入不可行。
- 反汇编确认卡点 `0x8D9CEC` 在 `ldr x9,[x0,#8]` 之后，真机现场 `x9` 已加载有效对象；正解是从卡点现场精确恢复，而非从 body 入口重建动态栈。
- 探针在 SIGTRAP handler 内 dump 物理 SP±栈窗口（0x2000）+ heap 寄存器对象窗口（±0x100）+ meta 记 `snap_pc`；同一次运行抓取保证 ASLR 地址一致。
- 同址快照 `trap2_snap/` 的 `[x0+8]` 与真机 `x9` 逐位一致，证实回放零栈是根因；新增 `e34_trap_restore.py` 从 `snap_pc` 带真机 31 寄存器 + 栈/堆窗口起跑，推进 41→80 条指令。
- 边界：80 条后仍是逐层 libflutter C++ helper 对象依赖（`bl 0x888ea4` 返回值未覆盖）；但「任意真机断点现场离线精确恢复并继续执行」能力已验证。回归 E25 9/9、E26 7/7、E30 18/18。

### E35/E36 —— 卡点恢复 80→6151 条：内存覆盖 / TBI 别名 / LSE 兼容（2026-12-04）

- E35: trap 现场 dump 16MB heap 并在回放覆盖零页，80→113；证实 `0xheap_base−0x100000000` 型 null 伪值是「未捕获对象读到 0」产物。
- E36: 16MB isolate 区 dump 覆盖 GOT 重定位目标（GOT 值本身已正确捕获在 rw1 blob），113→151；补 THR 的 TBI tagged 别名 151→486。
- LSE 兼容: Unicorn 2.1.4 不支持 `casl`，清 `libflutter+0xab751c` CPU feature flag 走 `ldxr/stxr` 路径，486→6151 条指令，穿过 C++ helper 进入 Dart 运行时。
- 边界: 6151 后卡在 16MB ISO 窗口上界外的 `READ_UNMAPPED`；32MB dump 已实现但逐页 map 超时，待优化。
- 沉淀三类可复用缺口修复: 整段内存覆盖 / TBI tagged 别名 / CPU feature(LSE)兼容。回归 E25 9/9、E26 7/7、E30 18/18。

### E37 —— 大区预映射 bulk 优化 + ISO 窗口边界辨析（2026-12-04）

- 性能:HEAP/ISO 16~32MB dump 与 rwptr/tls/thr 子区重叠导致整段 map 失败→逐页回退(32MB≈4 分钟)。改为大区在所有子区之前整段 map+write,子区后续 mem_write 覆盖,映射从 4 分钟→秒级。
- 16MB 快照精确复现 6151 条。32MB 快照同样 6151,卡点 `0x73501d97f0` 反汇编显示已进入 Dart JIT 生成代码(`ldxr/stxr`+`bl` 到 ISO 内),卡点是 JIT `ldr w22,[x0]` 引用对象。
- 64MB 快照卡点 `0x792dc01408` 反在窗口起点之前,证实卡点地址随运行/现场而异,非单一窗口边界。
- 结论:扩大窗口无法根除卡点;真正缺口是 Dart JIT 动态区对象图的完整快照/按需扩展。工具侧沉淀:大区 bulk 预映射能力。回归 E25 9/9、E26 7/7、E30 18/18。

### E38 —— JIT 随机化决定性实验：一次快照跑完 main body 不可行（2026-12-04）

- 64MB 快照回放 313 条；截断成 16MB 仍 313 → 与 dump 长度无关。
- 连抓两次同 trap 现场快照，回放推进 313 vs 113 条、卡点 READ vs FETCH；两次 ISO dump md5 不同、非零页 644 vs 387。
- 结论：Dart JIT 按运行时 profile 动态生成，每次运行代码布局/对象图不同，一次快照无法离线端到端重放含 JIT 的长函数——这是方法边界，非工程缺口。端到端 truth 限定在 AOT 静态代码函数（E30 ddg 18/18）；含 JIT 函数用"真机断点现场恢复→离线重放→必要时回真机再抓"迭代调试。已入 POSITIONING.md 第八节。回归 E25 9/9、E26 7/7、E30 18/18。

### U9 —— LocalSend 第二 App 跨版本验证（2026-12-04，进行中）

- 版本隔离：`gen_probe_config.py` 从符号化 libflutter / libapp 动态符号 / ELF PT_LOAD 生成 `faee_probe_config.h`；同一份 `faee_probe.c` 编出 Billd 3.10.8 与 LocalSend 3.11.5 两个变体，VM API、flag、null_、THR、DLRT、RW 段、LSE flag、初始化指纹不再写死。
- 真机：LocalSend 1.19.0 SO 推入 `/data/local/tmp/faee`（设备原装 1.17.0 不动）；`e9closure` 扫出 204 个 App 私有函数；`_parseEntry 's:feat: add dark mode'` truth 为 category=0/scopes=[]/breaking=0/text="add dark mode"。
- 抓现场：新增 x15(Dart SP) 栈窗口、向下 ISO 窗口、32MB heap、版本化 LSE flag 元数据、`s:` 实参支持。
- 回放：扩展 `e34_trap_restore.py` 的返回停靠/返回值解码/truth 对照/SVC 兼容，推进 118080 条指令后返回值仍与 truth 不符（进入 JIT/原生代码），按 E38 边界如实标记 U9 未通过。
- 回归：E25 9/9、E26 7/7、E30 18/18、Maven 32/32。
- 追加：AOT 函数体/wrapper 直接调用模式与 irregexp flag、throw hook 均已实现；`_parseEntry` 直调仍落入 ThrowExceptionHelper → StackFrameIterator，U9 端到端 truth 不通过，按 E38 边界记录。
- U10：v1.2.0 发布文档已整理（README/CHANGELOG/ROADMAP/POSITIONING），本地提交，不推送、不建远端 tag。

### U9 端到端 truth（AOT 叶子函数，完成）

- 目标改为零值参数闭包 `_emptyPatterns@939519251`；真机 `FAEE_DUMP` 返回 cid=86、ToString=`{}`、0x20 字节对象字段。
- `e25snap` 增加 `z:` 零参；探针 dispatch dump 从 0x20000 扩到 1MB（索引到 0x843d0）；回放补 dispatch/PP tagged 别名与按对象头 size 截断的 raw truth 对照。
- Unicorn 从真机现场恢复执行 788 条指令，返回对象 cid=86 且 0x20 字节与真机逐字段一致；两次独立运行均 `truth_pass=true`。复现：`py -3.12 unicorn_poc/u9_e2e.py`。
- 范围：仅 AOT 静态代码叶子函数；JIT 长函数仍按 E38 边界迭代调试。回归 E25 9/9、E26 7/7、E30 18/18、Maven 32/32。
