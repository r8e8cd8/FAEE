# 闭源样本黑盒还原加密函数（BilldDesk，40/40）

> 2026-12-04，样本：**BilldDesk v0.659.0**（商业闭源远程桌面 App），设备：Pixel 6 / Android 13。
> 结论：真机 AOT 直调结果 = Unicorn 离线执行结果，**40/40 逐值一致**。

## 1. 为什么要做这个

上一轮 `docs/CRYPTO_E2E.md` 用的是开源 LocalSend，且验证链里包含 SDK 的 `SystemHash` 参考实现（`internal.dart`）。为排除"因为看过源码才还原出来"的质疑，本轮换成**闭源样本**，并把验证收紧成**纯黑盒**：

- 样本二进制里没有 Dart 源码、RootLibrary 是混淆名 `Rbi`；
- 验证过程**不计算任何 Python 参考值、不读 SDK 源码、不引用函数名语义**；
- 真机 AOT 直调（`e20hash`）的结果是**唯一真值**，Unicorn 离线执行同地址同参数去对齐它。

## 2. 目标定位（机器码层，不看源码）

入口来自 E18e 对 `libapp.so` 机器码的结构识别 + 24/24 差分验证（报告 `unicorn_poc/e20_out/billd_e18e_blackbox/e18e_report.json`，`slots_match_sdk=true`）：

| 目标 | vaddr | 参数槽位 | 机器码差分 |
|---|---|---|---|
| hash2 | `0x37ed40` | x1,x2,x3 | 24/24 |
| hash3 | `0x37ec9c` | x1,x2,x3,x5 | 24/24 |
| hash4 | `0x37ebd4` | x1,x2,x3,x5,x6 | 24/24 |
| hash5 | `0x37eae8` | x1,x2,x3,x5,x6,x7 | 24/24 |

这些是 Dart 运行时的哈希/混合原语（`Object.hash` / HashMap 键路径实际调用的计算函数），属于 AOT 静态代码。**分析者不需要知道它们的 Dart 名字或实现**，只要知道机器码入口和参数槽位约定。

## 3. 验证方法

```
py -3.12 unicorn_poc/crypto_blackbox.py --per-func 10
BLACKBOX_SUMMARY 40/40 report=unicorn_poc/crypto_blackbox_out/crypto_blackbox_report.json
```

每个函数 10 组 32 位随机参数：

1. **真机**：`faee_probe e20hash <vaddr> <slots...>` 在闭源 App 的 SO 映射上直调，取 x0 结果 → 真值；
2. **离线**：Unicorn 加载同一 `libapp.so`，在同一地址、按同一槽位写寄存器后执行到返回 → 结果；
3. **比对**：两者逐值相等且离线执行无异常访问（`unicorn_clean=true`）才算 PASS。

脚本里**没有** `combine/finish` 之类的参考算法——真机输出就是标准答案。这比上一轮的"三方对照"更严格地证明了工具能力来自对机器码的执行，而非对源码的了解。

## 4. 结果

40/40 全部 PASS。报告 `crypto_blackbox_out/crypto_blackbox_report.json` 逐条记录了参数（hex）、真机真值、离线结果和 clean 标志。

附带印证：BilldDesk 与 LocalSend（同代 Dart）的哈希结果逐值相同（例如 `hash2(1,2,3)=0x10585c2d`），说明工具还原的是 Dart AOT 的确定性计算本身；但本轮所有结论都只依赖闭源二进制 + 真机，不依赖对开源的阅读。

## 5. 边界（如实标注）

- 覆盖的是闭源 App 里 Dart 运行时的**哈希原语**（纯叶子 AOT）。业务层 AES/RSA/SHA256 若走多段 helper / JIT，仍按 E38 边界迭代调试。
- 真机对照环节需要设备在线；但离线执行路径本身不依赖设备，这才是"快照/静态代码离线还原"的核心能力。
- 入口靠机器码识别，不对任意地址盲调。

## 6. 复现

```bash
# 设备在线（Billd 探针 + SO 部署在 /data/local/tmp/faee_billd）
py -3.12 unicorn_poc/crypto_blackbox.py --per-func 10
```

探针（默认 Billd profile）:`faee_probe_billd`，部署目录 `/data/local/tmp/faee_billd`。
