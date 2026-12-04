# U9 验收：第二个 Flutter App（LocalSend）端到端 truth

**结论：通过（AOT 静态代码叶子函数口径）。** 第二个 App 的函数发现、真机 truth 采集、真实运行时现场快照、离线恢复执行、逐字段对照全链打通，并在 4 个不同目标上重复成功。

## 1. 环境与口径

- App：LocalSend 1.19.0（Dart VM 3.11.5）；设备 `792884ac` 在线。
- 设备侧不替换系统 App：把本地 1.19.0 的 `libapp.so` / `libflutter.so` 推到 `/data/local/tmp/faee`，由宿主 `faee_host`（`e9invoke` / `e10sig`）和探针 `faee_probe`（`e25snap`，`-DFAEE_PROFILE_LOCAL` 变体）`dlopen`。
- 版本偏移由 `gen_probe_config.py` 从符号表生成 `faee_probe_config.h`，不在 C 源码写死 Billd/LocalSend 地址。
- truth 口径：真机 `FAEE_DUMP` 输出的返回对象头 `cid` 与对象自身 0x20 字节（按对象头 size 截断，0x20 之后是相邻对象，逐次运行本就不同）。

## 2. 目标选择（不是为单个函数调参）

`faee_host <dir> e10sig '' ''` 扫出全部 444 个去重闭包，其中 **49 个零值参数闭包**。先排除需要 getter receiver 的字段 getter（如 `_$locale` 需要 `SettingsState`，自动填参会抛类型错误）和需要命名参数的闭包（如 `_remainingTimeLong` 需要 `h/m`），再从中选 4 个跨包、返回类型不同的 AOT 叶子：

| 闭包 | 来源库 | 真机 ToString | 真机 cid | 回放指令数 | 校验 |
| --- | --- | --- | --- | --- | --- |
| `_emptyPatterns` | package:intl/date_symbol_data_custom.dart | `{}` | 86 | 788 | `raw_obj=true, cid=true` |
| `_emptySymbols@939519251` | package:intl/date_symbol_data_custom.dart | `{}` | 86 | 788 | `raw_obj=true, cid=true` |
| `_sl_rule@1044013397` | package:intl/src/plural_rules.dart | `PluralCase.OTHER` | 10327 | 748 | `raw_obj=true, cid=true` |
| `_newEmpty@3099033` | dart:_compact_hash | `{}` | 88 | 763 | `raw_obj=true, cid=true` |

矩阵结果 **4/4 通过**，报告：`unicorn_poc/u9_out/u9_truth_matrix_report.json`；签名取证：`unicorn_poc/u9_out/e10sig_all.log`。

## 3. 端到端链路与复现

每一步都是真机证据驱动，不用伪造对象池：

1. 真机 `e9invoke <func>` + `FAEE_DUMP=1` → 返回对象 cid / 0x20 字节字段 truth。
2. 真机 `faee_probe <dir> e25snap <func> '' z:` → 抓 AOT 闭包入口现场：PP/dispatch/THR、完整寄存器、Dart SP 栈窗口、32MB heap、64MB ISO、LSE flag。
3. `adb exec-out tar` 拉快照到本地。
4. `e34_trap_restore.py --heap-dump --iso-dump --no-lse --stop-at-return --decode-result --truth` → 同址加载 SO、恢复现场、离线执行到返回点，按对象头截断后逐字段对照。

复现命令：

```bash
py -3.12 unicorn_poc/u9_e2e.py                         # 单目标 _emptyPatterns
py -3.12 unicorn_poc/u9_e2e.py --matrix                # 四目标矩阵（需设备）
py -3.12 unicorn_poc/u9_e2e.py --matrix --aggregate-only  # 离线汇总已有报告
```

## 4. 回归与边界

- 同步回归：E25 9/9、E26 7/7、E30 18/18、Maven 32/32。
- `_parseEntry` 的正则路径、`main` body 等含 JIT 的长函数仍按 E38 边界处理：**一次快照不能端到端重放运行期生成代码**，采用「真机断点现场恢复 → 离线重放 → 需要时回真机再抓」的迭代调试。
- E30 的 `ddg` wrapper 18/18 仍是复杂对象返回值的金标准；U9 的 4/4 是跨 App 通用性的证据。
- 自定义实参探索（**非验收**）：`u9_e2e.py --arg-matrix` 支持 `s:` 实参；真机可取得 `canonicalizedLocale`、`shortLocale`、`localeExists`、`buildRegExpFromIpFilter` 的 truth（cid=94/94/63/79）。但 `canonicalizedLocale` 离线回放 948 条指令后 `READ_UNMAPPED`，静态反汇编显示它经 dispatch `blr` 与多段字符串 helper，判定落入 E38 运行期生成代码边界，**不纳入发布承诺**。后续优先试更简单的 `localeExists`（内层主路径 13 条指令、无 `blr`）。
- 跨设备复核（**非验收**, 2026-12-04）：换到 Pixel 6 / Android 13 后，真机 truth 仍可取得，但同一零参数现场在离线回放中只推进 166 条指令就因未映射的 tagged 页失败；用 HEAD 探针源码重编对照也复现，排除本次探针改动引入。探针已补二级 tagged 指针闭包 dump（`rwptr_count` 50→92），补齐后推进到 172 条指令。
- **根因已定性（2026-12-04 晚）**：第二个障碍不是漏 dump，而是 E38 JIT 边界。失败 PC 落在 libflutter vaddr `0x9727ec`（`ldr x21,[x8,#0x3f8]`）→ 随后执行 `bl 0xa6f390`，该 stub 是 `adrp x16,0xad7000; ldr x17,[x16,#0xd90]; br x17` 的 PLT/GOT 间接跳转，运行时目标 `0x73b23b63d0` 完全在 libflutter 映射之外，属运行时生成的 JIT 代码。堆 dump 再全也无法覆盖此类 `br x17` 目标；这是与 `_parseEntry` 相同的 JIT 随机化边界，非工程 bug，继续堆 dump 无收益。因此 4/4 矩阵口径绑定原验证设备，**不宣称跨设备/跨 OS 版本通用**；跨设备的 JIT 长路径需按「真机断点现场恢复 → 离线重放 → 回真机再抓」迭代调试。
- **边界判定已工具化**：`e34_trap_restore.py` 加载时收集两个 SO 的全部可执行 PT_LOAD 区间；`FETCH_UNMAPPED` 时若目标（去 TBI 标签后）不在任何静态段内，报告写入 `boundary=JIT_RUNTIME`、`verdict=E38_JIT_BOUNDARY`，并在 `first_error`/`limits` 给出"非漏 dump、补页无收益"的定性。读/写类未映射错误不标注，避免把可补页缺口误判为边界。新设备失败现场回放已验证产出 `E38_JIT_BOUNDARY`，原设备 4/4 矩阵与 Java 32/32 无回归。
- 未覆盖：命名参数、getter receiver、double 实例化函数；这些属于工具链待补能力，不在本次验收范围。
