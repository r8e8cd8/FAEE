# 快速上手（从零开始）

本文档面向第一次拿到本项目的用户：**照着做就能跑通**，不假设你了解本项目的实验背景。

- 适用版本：v1.0.0
- 最后更新：2026-12-03
- 全程零 Python 三方依赖（仅标准库）

---

## 0. 先弄清这个项目能做什么（和不能做什么）

**能做的**：给你一个 Flutter/Dart AOT 安卓 App（APK），本工具能自动完成：

1. 从 APK 提取 `libflutter.so` / `libapp.so`，识别 Dart 版本与 Flutter engine revision；
2. 从 Flutter 官方符号包解析出 Dart VM 的全部调用偏移，生成环境档案（profile）；
3. 为这个 App 生成定制的 host 二进制，编译后用 adb 推送到真机并冒烟验证启动链；
4. 在真机上发现对象、解析签名、验证业务语义（已在 LocalSend 上完整闭环）。

**不能做的 / 未验证的**（不要拿这些当已实现）：

- 仅支持 **arm64-v8a** 安卓设备，多 ABI / 多设备未验证；
- 动态层只实测过 LocalSend 3.11.5 与 BilldDesk 3.10.8；
- Dart 3.14.0 为结构性不支持（内部符号重构），工具会明确拒绝，不会伪造通过；
- 命名参数（named arguments）不支持；getter receiver 未测；第二 App 的完整调用能力未验证。

详细边界见 `CHANGELOG.md` 与 `E16_VERSION_MATRIX.md`。

---

## 1. 环境准备

### 必需

| 项目 | 要求 | 说明 |
|---|---|---|
| Python | 3.8+（实测 3.8.5） | 使用 postponed annotations，零三方依赖，无需 `pip install` |
| Android SDK / adb | 任意近期版本 | `adb` 需在 PATH 中，用 `adb devices` 验证 |
| Android NDK | r25+（推荐 r28） | 提供 `clang` 与 `llvm-nm`，见下方自动探测 |
| 真机 | arm64-v8a，开启 USB 调试 | emulator 未验证，建议真机 |
| 网络 | 首次画像需联网 | 下载 Flutter 官方 symbols.zip（约 40MB，支持断点续传） |

### 让工具找到 NDK（三选一）

工具按以下顺序自动探测，**通常你什么都不用配**：

1. 命令行显式指定：`--ndk /path/to/ndk`（同时适用于 `profile-build` 和 `deploy`）；
2. 环境变量 `ANDROID_NDK_HOME` 或 `ANDROID_NDK_ROOT` 指向 NDK 根目录；
3. 环境变量 `ANDROID_HOME` / `ANDROID_SDK_ROOT` 下的 `ndk/` 子目录（取版本号最高的）。

验证探测结果：

```bash
python -c "import sys; sys.path.insert(0,'runtime'); import ndk_tools; print(ndk_tools.find_ndk_root()); print(ndk_tools.find_clang()); print(ndk_tools.find_nm())"
```

三行都应打印出具体路径。若报"未找到"，用 `--ndk` 显式指定即可。
单独指定工具也可用 `--clang` / `--nm`。

### 设备连接

```bash
adb devices
```

应看到一行 `xxxx device`。若有多台设备，全链路命令都加 `--serial <设备号>`。

---

## 2. 五分钟跑通（推荐先用已有 profile）

仓库自带两份已验证档案（`localsend-arm64.json`、`billd-arm64.json`），
无需画像即可先验证工具链是否工作。

```bash
cd flutter-aot-inspector

# 1) 离线自检：不依赖设备，应全绿（装了 unicorn 时含 sandbox 回归）
python faee_cli.py test

# 2) 查看能力清单
python faee_cli.py capabilities

# 3) 环境核验：确认设备与 profile 匹配（需设备在线，装好对应 App）
python faee_cli.py verify --profile localsend-arm64

# 4) 设备在线时跑端到端（离线 23 + 端到端 9 = 32 项）
python faee_cli.py test --e2e
```

> 已有 profile 里记录了采集时的 `device_serial`，那只是**证据字段**，不是运行前提。
> 实际设备由 `--serial` 指定；不指定时自动使用当前唯一在线设备。

---

## 3. 分析你自己的 App（完整流程）

### 第 1 步：自动生成 profile

```bash
python faee_cli.py profile-build \
  --apk /path/to/your_app.apk \
  --profile-id myapp-arm64 \
  --app-name MyApp \
  --app-version 1.0.0 \
  --package com.example.myapp
```

这一步会：

- 提取 APK 里的 `libflutter.so` / `libapp.so`（要求含 `lib/arm64-v8a/`）；
- 联网验证 engine revision（拿不到官方符号包会明确报错，不生成不可信档案）；
- 解析全部偏移并**校验必需项齐全**，缺一项就拒绝，不会伪造；
- 输出 `profiles/myapp-arm64.json`，每项偏移带 `applies_to` + `evidence`。

若已有本地符号包，加 `--symbols-zip /path/to/symbols.zip` 可跳过下载。

**默认拒绝覆盖已有 profile**。确认要重建时加 `--force`。

### 第 2 步：一键部署到真机并冒烟

```bash
python faee_cli.py deploy \
  --apk /path/to/your_app.apk \
  --profile-id myapp-arm64 \
  --app-name MyApp \
  --app-version 1.0.0 \
  --serial <设备号>
```

一条命令串起：画像 → host 变体生成 → NDK 交叉编译 → adb 推送 → e3 冒烟。
输出是 JSON，`steps` 里每步都有 `ok` 与 `detail`；全绿才返回 0。

- 若第 1 步已生成 profile，这里会复用它（不会重新下载符号包）；
- 设备目标目录默认从 profile 的 `host_lib_dir` 读取，一般无需手动指定；
- 若确实要指定 `--remote-dir /data/local/tmp/xxx`，在 **Git Bash** 下需在命令前加
  `MSYS_NO_PATHCONV=1`，否则 MSYS 会误转路径（PowerShell / CMD 无需）。

### 第 3 步：发现对象 / 解析签名 / 执行验证

```bash
# 看这个 App 的分析能力状态
python faee_cli.py capabilities --status verified -v

# 环境核验（二进制指纹比对）
python faee_cli.py verify --profile myapp-arm64

# 四路基线回归（需设备在线）
python faee_cli.py regress --profile myapp-arm64

# 执行流水线（以 LocalSend _parseEntry 为例）
python faee_cli.py run _parseEntry "s:feat: add dark mode" \
  --profile localsend-arm64 --irregexp --validate \
  --report reports/my_run.md
```

`run` 的 `passed` 只有在 7 个阶段全部通过时才为 true；任一阶段失败即停止并说明原因。

---

## 3.5 Sandbox：真机 dump → 离线 decode → Unicorn 重放（一条命令）

把实验 E21/E22 的闭环工程化为 `sandbox` 子命令：在真机 isolate 里创建真实
String 对象并只读 dump，离线按 AOT 布局独立 decode，再送入 Unicorn 让
libapp.so 里的真实 PP getter 机器码读出并逐值比对。

```bash
# 可选依赖（仅重放阶段需要；不装也能跑 dump/decode 两段）
python -m pip install unicorn

# 完整闭环：自动画像 -> 部署（含 e21dump stage）-> dump -> decode -> 重放
python faee_cli.py sandbox --profile billd-arm64 --deploy     --apk BilldDesk_v0.659.0.APK --app-name BilldDesk --app-version 0.659.0     --work-dir ../analysis/autobuild --out ../analysis/sandbox_billd

# 设备不在线时，离线复核已有的 dump 日志
python faee_cli.py sandbox --profile billd-arm64     --from-dump path/to/e21_dump.log --libapp path/to/libapp.so

# 自定义探针文本（非 ASCII 自动走 hex 编码传递）
python faee_cli.py sandbox --profile billd-arm64 "hello" "中文探针"
```

判据：4 阶段（deploy/dump/decode/replay）全部 ok 且每组 dump 的 decode 值
与真机 truth 逐字节一致，`passed: true`。

边界（报告里也会带上）：
- 只解码 OneByteString(cid=94) / TwoByteString(cid=95)；其他对象需按布局扩展。
- 重放的是真实 PP getter 机器码（自动定位 + 自检），不是业务函数；
  不等于通用快照反序列化。
- profile 必须是 `profile-build` 生成的完整档案（手写基线档案无 Dart API 偏移）；
  libapp.so 的 SHA-256 必须与 profile 一致，跨二进制重放会被拒绝。

---

## 4. CLI 命令一览

| 命令 | 作用 | 需要设备 |
|---|---|---|
| `test` | 统一测试入口（离线 23 项） | 否 |
| `test --e2e` | 加跑端到端 9 组（共 32 项） | 是 |
| `profiles [id]` | 列出 / 查看环境档案 | 否 |
| `capabilities [--status X] [-v]` | 查看能力注册表与证据 | 否 |
| `verify --profile ID` | 实测环境与 profile 对照（含 SHA-256） | 是 |
| `regress --profile ID` | 四路基线回归 | 是 |
| `profile-build --apk ...` | 从 APK 自动生成 profile | 否（需联网或本地符号包） |
| `deploy --apk ...` | 一键画像→部署→冒烟 | 是 |
| `run <函数> <参数...>` | 走完整 7 阶段执行流水线 | 是 |
| `sandbox --profile ID` | 真机 dump → decode → Unicorn 重放闭环 | 是（`--from-dump` 可离线） |

通用项：`--json-log` 让日志走结构化 JSON；失败时 stdout/stderr 输出 `reason` + `hint`。

---

## 5. 常见问题

**Q：报"未找到 aarch64 NDK clang" / "未找到 llvm-nm"**
A：按第 1 节设置 NDK 探测路径；或显式 `--ndk` / `--clang` / `--nm`。

**Q：报"APK 缺少 arm64-v8a 二进制"**
A：该 APK 不含 `lib/arm64-v8a/libflutter.so` 或 `libapp.so`，不是 Flutter AOT arm64 App。

**Q：报"engine revision 未能验证"**
A：网络拿不到官方 symbols.zip。可手动下载后传 `--symbols-zip`；工具不会跳过验证。

**Q：报"缺少生成 host 变体的必需偏移"**
A：该 Dart 版本内部符号已重构/移除（如 3.14.0）。这是结构性不支持，**不要试图伪造补齐**。
详见 `E16_VERSION_MATRIX.md`。

**Q：报"profile 已存在，拒绝覆盖"**
A：这是防止误覆盖已验证档案的保护。确认要重建时加 `--force`。

**Q：推送失败，目标路径变成了 `C:/Program Files/Git/data/...`**
A：Git Bash 的路径转换。加 `MSYS_NO_PATHCONV=1` 前缀，或干脆不传 `--remote-dir`（推荐）。

**Q：换成自己的 App 后，`run` 报语义验证失败**
A：语义预期来自 LocalSend `_parseEntry` 的源码推导，不适用其它 App 的业务函数。
对新 App 应使用对象发现 / 签名分析能力，不要套用 LocalSend 的语义断言。

---

## 6. 输出与证据

- `faee_cli.py` 的结果输出为 JSON，每条能力结论带 `evidence`（实验编号 + commit）；
- `reports/` 下可落盘证据报告（`run --report`）；
- 实验基线见 `../实验记录.md`、`../host/*_raw.log`；
- 能力真值表见 `config/capability_registry.json`。

**红线**：不伪造对象/签名/入口点，不改 AOT 快照，不改 `../host/faee_host/faee_host.c`，
偏移不得跨二进制照抄。任何"降级"都会在输出顶部生成警示注释，不会静默通过。
