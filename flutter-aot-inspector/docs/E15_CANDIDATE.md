# E15 第二个 App 候选核验：BilldDesk

> 记录时间：2026-12-02 23:20
> 目的：固化 E15 第二 App 候选的事实核验与接入障碍，避免后续凭印象决策。
> 硬约束：E15 只要求「对象发现 + 签名分析」，不要求完整调用能力。

## 1. 候选选择过程

按用户要求「国内 + 大众 + 开源 + 小 APK + Flutter AOT」筛选，结论：

- 国内国民 App（闲鱼/抖音/微信/美团）全部闭源，或虽 Flutter（闲鱼）但加固无源码 → 排除。
- 国内开源 Flutter 客户端（flutter-go / FlutterDouBan / zhihu-flutter / wechat_flutter）无 release APK，且本机无 Flutter 工具链 → 排除。
- 用户放宽「国内」后，最终由用户指定 **BilldDesk**（国内开源远程桌面，对标 ToDesk/向日葵，GitHub ~9.7k star）。

## 2. APK 事实核验（已完成）

本地文件：`C:\Users\yfh\Desktop\BilldDesk_v0.659.0.APK`

| 项 | 实测值 |
|---|---|
| 版本 | v0.659.0（官网 desk-api.hsslive.cn 查得，update 2026-11-30） |
| 大小 | 52,396,569 B ≈ 50.0 MB |
| SHA-256 | `0169268b44a4dd3e05cf2e54a377e5c3f9d976f57f5683a676f73aa74fdef28d` |
| 包名 | `com.hsslive.billd_desk_flutter_pro` |
| arm64 关键库 | `libapp.so` 7.8 MB + `libflutter.so` 10.6 MB |
| flutter_assets | 56 项，完整 |
| **Flutter AOT 判定** | ✅ 真 AOT（libapp.so + libflutter.so 齐备） |
| Dart 引擎版本 | **3.10.8 (stable), 2026-01-27, android_arm64** |
| 对比 LocalSend | 3.11.5 (stable) —— **版本不同** |

设备上已安装：`adb install -r` 成功，`pm list packages` 可见该包。

## 3. E15 接入的核心障碍（关键）

`host/faee_host/faee_host.c` 采用**独立 dlopen + Dart_Initialize 建 isolate** 模式（非附着到运行进程），
并把以下偏移**全部按 LocalSend 3.11.5 的 libflutter.so / libapp.so 写死**：

- `VM_SYMS[]`：30+ 个 Dart API 函数地址（`Dart_Initialize` 0xa1a72c … `Dart_ListLength` 0x2618c 等）
- `FLAGS_INITIALIZED_ADDR` = 0xaf70ec
- `FLAG_PRECOMPILED_MODE_ADDR` = 0xaf10b8
- `FLAG_INTERPRET_IRREGEXP_ADDR` = 0xaf5170
- `NULL_SENTINEL` = 0xaea1d0（多处）
- `Dart::vm_isolate_` = 0xaf8868
- `APP_SYMS[]`：VM/Isolate snapshot data+instructions 偏移
- `DART_INIT_FIRST32` 指纹（32 字节）

BilldDesk 是 Dart 3.10.8，上述偏移**无一相同**。直接用会导致：

- `memcmp(g_fn[S_INIT], DART_INIT_FIRST32, 32)` 指纹校验失败 → 立即退出；或
- 写到错误的 BSS 地址 → SIGSEGV / 内存破坏。

现有 `host/ref/` 全部是 3.11.5 资源（`libflutter_symbols.so` 141MB、`class_id_3115.h`、
`dart_api_3.11.5.h` 等），没有 3.10.8 符号库。

## 4. 结论与待决策

- **APK 层**：BilldDesk 满足「国内大众 + 真 Flutter AOT」，是合格候选。
- **接入层**：要跑通 E15，必须重定位 3.10.8 的全套偏移，并让 host 从 profile 读取偏移——
  这与用户「不改 `faee_host.c`」的既有约束冲突。

可行路径（待用户选择）：

1. **改 host 支持 profile 驱动偏移**（新增参数/环境变量，把偏移外置到 `profiles/billd-arm64.json`，
   不改动已验证的 stage 逻辑）。工程上最干净，但触碰了 `faee_host.c`。
2. **为 3.10.8 做一套独立 host 变体**（复制 `faee_host.c` 为 `faee_host_3108.c`，只改偏移表），
   原 `faee_host.c` 字节不变，保住基线；但需要 3.10.8 带符号 libflutter.so 来做 llvm-nm 定位。
3. **换用与 LocalSend 同 Dart 版本（3.11.5）的第二 App**，可复用现有 host 偏移，但需要重新筛选候选。

> 未决：以上三条需用户拍板。在拍板前不修改任何 host 代码，不宣称 E15 完成。
