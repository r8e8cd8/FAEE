# 跨 Dart 版本通用性实证：eBay Motors 3.6.2

## 背景

此前已被问到"换一个 App 是不是要从零做、项目有没有通用性"。本文用第三个 App
（eBay Motors 3.70.0，Dart 3.6.2 / engine `82bd5b7209295a5b7ff8cae0df96e7870171e3a5`）
给出可复核的实证，划清"通用层"与"适配层"的边界。

## 结论一句话

**通用层换 App 零改动；只有 VM 内部结构按 Dart 大版本适配一次。** 这不是项目缺陷，
而是 Dart AOT 的客观规律——Blutter / reFlutter / AOTopsy 同样按版本工作。

## 零改动即通过的证据（通用层）

1. **AOT 加载器**：`unicorn_poc/p4_crossapp_loader.py` 直接吃下 eBay 3.6.2 的
   `libapp.so`，3 个 PT_LOAD 段逐字节一致，instructions / snapshot 符号全部识别。
   与 Billd / LocalSend 走同一套代码，无版本分支。
2. **静态加密常量扫描**：一条 strings 扫描在未见过的闭源 App 里定位到
   `RSA_ECB_PKCS1Padding`、`AES_CBC_PKCS7Padding`、`MD5_HASH`、
   `package:crypto/src/sha256.dart`、`client_secret`、`should_encrypt_storage`。
3. **Runtime Profile 生成**：`faee_cli.py profile-build --engine-revision`（上一轮为闲鱼
   新增的入口）直接复用到 eBay，41 项偏移一次产出。
4. **配置生成**：`gen_probe_config.py --json` 从官方符号包同源产出 32 VM API + 4
   snapshot + flags + DLRT + sha256 的 `.vm.json`。

## 适配层的一处真实版本差异

Dart 3.6.2 没有 `DLRT_ExitIsolateGroupBoundIsolate` 符号（3.11.5 有）。处理：
- `gen_probe_config.py` 新增 `optional()`，缺失符号记 0，消费方跳过，不伪造；
- `eBayVmOffsetsTest` 明确断言第 3 槽为 0、前两槽非零。

这是"换大版本要改一次"的具体例子，改动量是几条 optional 降级，不是重做工具。

## 本轮顺带修复的真实 bug

- `p4_crossapp_loader.py`：展示用 app 名硬编码为 "LocalSend v1.19.0"，改为从路径推断。
- `runtime/profile.py`：`list_profiles()` 把 `*.vm.json`（U11 Java 侧配置）误当成
  runtime profile 枚举，导致离线自检 2 例 ERROR；改为排除 `.vm.json`，自检 41/41 恢复。

## 验证

- Maven：`36/36`（原 34 + eBay 跨版本 2）
- inspector 离线自检：`41/41`
- eBay sha256：libapp / libflutter 与 profile 精确一致（测试内打印 expected=actual）

## 边界（未承诺）

- 真机 oracle 的 C 探针 `faee_probe.c` 仍深度绑定 3.11.5 结构（InitializeParams / 对象头 /
  ClassId）。对 eBay 跑真机 oracle 需移植这些结构，本轮未做，不宣称已支持。
- 因而"具体函数 = 哪种魔改加密"的端到端结论对 eBay 尚未产出；本轮证明的是
  "发现 + 配置 + 加载 + 校验"这一跨版本通用底座。

## 追加：执行层跨版本验证（2026-12-05，晚）

上文"边界（未承诺）"里"本轮只做到配置/加载层"已被后续工作推进，追加实测结果：

- **新的版本差异**：`Dart_InitializeParams.version` 在 3.6.2 是 **8**（3.11.5 是 9），
  直接套 9 会得到 `Dart_Initialize: Invalid Dart_InitializeParams version`。
  已把该值做成 `.vm.json` 的 `initialize_params_version` 字段，`gen_probe_config.py` 按版本表生成，
  `VmOffsets` / `DartVmRuntime` 读取；三份 profile 均已补齐并有测试断言。
- **eBay 3.6.2 独立 VM 真实执行**（`U11CrossVersionRuntimeTest`）：
  关卡 A 返回 NULL（svc=53，8GiB mmap 拦截 1 次，MAP_FIXED→mprotect 1 次，PR_GET_NAME 1 次）；
  `_newEmpty→"{}"`、`max(3,7)→7`、`max(10,2)→10`，全部走官方 `Dart_InvokeClosure`。
- **边界不变（收紧口径）**：eBay 未采真机 oracle，断言的是跨版本**语义一致性**；
  实测 `_newEmpty` 的 cid 从 3.11.5 的 88 变成 3.6.2 的 20683，
  真机 C 探针仍绑 3.11.5 结构，逐字节 truth 与 JIT 均未在 eBay 验证。
- Maven **51/51**；inspector 本环境离线自检 38 项全 ok（37 passed / 1 skipped）。

## 追加：3.6.2 真机 C 探针自动生成与 oracle 采集（2026-12-05 晚）

- `host/faee_host/gen_ebay_probe.py`：从 `.vm.json` 自动生成 3.6.2 版 `faee_host.c`
  （32 API / 4 snapshot / 3 flag / null / DLRT / 指纹 / version=8），逐项断言替换命中；
  生成物不入库，不手改原 3000 行源码。
- Pixel 6 上 `/data/local/tmp/faee_ebay/` 独立部署（不覆盖 LocalSend 现场），
  `e9base` 指纹通过、`Dart_Initialize` 返回 NULL、isolate 可运行。
- 真机 oracle：`_newEmpty` cid=20683 / `{}` / 0x20 字节与独立 VM **逐字节一致**；
  `max(3,7)=7`、`max(10,2)=10` 一致。日志 `host/ebay_e9*_raw.log`，
  truth `unicorn_poc/u9_out/ebay_truth.json`，测试 `U11CrossVersionRuntimeTest` 强制断言。
- 边界：cid 与 3.11.5 不同（20683 vs 88），复杂业务对象解码器不通用；eBay 复杂函数真机 oracle 与 JIT 未做。

## 追加：具体加密函数锚点复核（2026-12-06）

任务 #107 要求把「某函数 = 何种魔改算法/何种模式」做成证据链。对 eBay 3.6.2 做了可复核的前置扫描，
结论是**当前样本没有本工具链可定位的具体加密函数锚点**，不把字段字符串冒充加密实现：

- 新增 `unicorn_poc/ebay_crypto_recon.py`：只读扫描 SHA-256 64 个标准 K 常量、AES S-box
  （16 字节前缀与完整 256 字节表）、加密库 package 字符串，并可合并 E18e 差分报告。
- 实测 eBay `libapp.so`：`sha256_k=0/64`、`aes_sbox256=False`、E18e 已验证 hash 家族 `0`
  （`unicorn_poc/e18e_out/ebay_e18e/e18e_report.json`：`family=0`、`others=40`）。
- `package:crypto/` 命中 4 处（digest_sink / hash / hash_sink / sha256.dart），
  但 `pointycastle` / `encrypt` / `cryptography` 均为 0；`RSA_ECB_PKCS1Padding` /
  `AES_CBC_PKCS7Padding` 是快照数据里的字段名字符串，不能由此推出存在可执行的 RSA/AES 函数。
- 报告：`unicorn_poc/e18e_out/ebay_e18e/crypto_recon.json`，
  `verdict=NO_CONCRETE_CRYPTO_ANCHOR`。口径：这只说明当前方法不能给出「具体函数=算法」结论，
  不等于 App 没有加密；若要继续该目标，需用户提供含可执行加密常量/已命名函数的样本或目标入口。
