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
