# 用 FAEE 还原真实 Dart AOT 加密/哈希函数（实证）

> 2026-12-04，样本：LocalSend 1.19.0，设备：Pixel 6 / Android 13。结论：**40/40 三方逐值一致**。

## 1. 问题与目标

"FAEE 能不能还原真实加密函数？"——用 Dart VM 核心的 `SystemHash.hash2–hash5` 做端到端验证。这些函数是 Dart `Object.hash`、`HashMap` 键混合、以及大量校验/签名前置逻辑实际调用的**哈希原语**，属于真正的 AOT 静态代码计算函数（不是字段 getter）。

## 2. 三方对照方法

对同一组参数，分别取三路结果，逐值比对：

| 路径 | 手段 | 可信度来源 |
|---|---|---|
| ① Python 参考实现 | `SystemHash`（SDK `internal.dart`）的 `combine/finish` | 与 AOT 机器码做 200/200 差分验证（E18e），非凭记忆 |
| ② Unicorn 离线执行 | `e18e_final.Exec` 直接执行 `libapp.so` 的真实 AOT 指令 | 不启动 App、不依赖设备 |
| ③ 真机 AOT 调用 | `faee_probe` 的 `e20hash` stage，纯汇编 trampoline 按 `x1,x2,x3,x5,x6,x7` 槽位传参后 `blr` | 真机同一地址直调，验证离线执行结果与真机一致 |

入口地址由 E18e 对 **LocalSend 的 `libapp.so`** 现场静态识别 + 24/24 差分验证得出（`slots_match_sdk=true`），不是从别的 App 套用、也不是猜的：

| 函数 | vaddr | 参数槽位 | 差分验证 |
|---|---|---|---|
| `SystemHash.hash2` | `0xba02d4` | x1,x2,x3 | 24/24 |
| `SystemHash.hash3` | `0xba0230` | x1,x2,x3,x5 | 24/24 |
| `SystemHash.hash4` | `0xba0168` | x1,x2,x3,x5,x6 | 24/24 |
| `SystemHash.hash5` | `0xba007c` | x1,x2,x3,x5,x6,x7 | 24/24 |

> 注意 Dart AOT hash 家族的参数槽**跳过 x4**（`ARGS_DESC_REG=R4` 约定）——这是历史上 e20raw 用 C ABI 传参失败、改汇编 trampoline 才通过的关键知识。

## 3. 结果

```
py -3.12 unicorn_poc/crypto_e2e.py --per-func 10
CRYPTO_SUMMARY 40/40 report=unicorn_poc/crypto_out/crypto_e2e_report.json
```

每个函数 10 组 32 位随机参数（含末位 seed），共 40 组：

- ① Python 参考 = ② Unicorn 离线：40/40 一致
- ② Unicorn 离线 = ③ 真机 AOT：40/40 一致
- 三方结果逐值相同，报告见 `unicorn_poc/crypto_out/crypto_e2e_report.json`。

**这台 Pixel 6 正是 U9 叶子闭包回放撞 JIT 边界的那台设备**——但这些哈希是纯叶子（不访存、不调用、无栈帧），因此不受跨设备 JIT 随机化影响，跨设备依然精确还原。这进一步说明边界来自 JIT 代码，而非设备本身。

## 4. 能说明什么、不能说明什么

**能说明**：FAEE 能对真实 Flutter App 里的 AOT 静态代码加密/哈希函数做端到端还原——静态定位入口 → 离线执行真实指令 → 与真机逐值一致。这正是"用静态分析结果再调试"的工作流；加密签名类逆向需要的正是这种短的、确定性的 AOT 函数。

**不能说明**（边界，如实标注）：

- 覆盖的是 Dart VM 的**哈希原语**，不是 App 业务层的 AES/RSA/SHA256 完整实现；后者若走多段 helper / JIT，仍按 E38 边界迭代调试。
- 只能是**已知入口**的函数：入口由 E18e 静态识别 + 差分验证保证，不是对任意地址盲调。
- 真机对照依赖设备在线；但离线执行路径（②）本身不依赖设备，这是"快照/静态代码离线还原"的核心。

## 5. 复现

```bash
# 设备在线（需要 faee_probe 部署在 /data/local/tmp/faee）
py -3.12 unicorn_poc/crypto_e2e.py --per-func 10
# 仅离线两方（Python 参考 vs Unicorn，不需要设备）
py -3.12 unicorn_poc/crypto_e2e.py --native-only
```
