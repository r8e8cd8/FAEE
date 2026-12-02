# E15 通用加载方案研究（Universal AOT Loader）

> 记录时间：2026-12-02 23:35
> 目标（用户原话）：「我要做的是通用的，想办法找到通用的方式加载」——
> 不为每个 App 手工重做偏移，而是让工具链自动适配任意 Flutter AOT App。

## 1. 问题本质

`faee_host.c` 采用**独立 dlopen + Dart_Initialize 建 isolate** 模式（非附着运行时进程），
把以下偏移按 LocalSend 3.11.5 写死：

- `VM_SYMS[]` 32 个 Dart API 函数地址
- `FLAGS_INITIALIZED_ADDR` / `FLAG_PRECOMPILED_MODE_ADDR` / `FLAG_INTERPRET_IRREGEXP_ADDR`
- `Dart::vm_isolate_`、`NULL_SENTINEL`
- `APP_SYMS[]`（来自 libapp.so，App 特定）

换任意 App（如 BilldDesk 3.10.8）时偏移全变，host 起不来。

## 2. 已排除的路线

| 路线 | 结论 | 证据 |
|---|---|---|
| `dlsym` 直接拿 Dart API | ❌ | stripped `libflutter.so` 只导出 50 个 `InternalFlutterGpu_*`，无 `Dart_*` |
| 机器码特征扫描 | ❌ | `DART_INIT_FIRST32` 在 3.10.8 里 0 命中；prologue 随版本变化 |
| 换同版本 App | ⚠️ 可行但不通用 | 违背「通用」目标 |

## 3. 通用方案（已验证可行）

**核心洞察**：stripped `libflutter.so` 自身携带足够信息，可自描述地定位到官方符号包：

1. **版本自识别**：so 内含 Dart 版本字符串
   `3.10.8 (stable) (Tue Jan 27 ...) on "android_arm64"` —— 正则可提取。
2. **engine revision 自识别**：so 内含 40-hex engine commit。
   实测 BilldDesk=`587c18f8...`，LocalSend=`42d3d75...`，与官方一致。
   （需剔除 3 个跨版本固定的 Dart SDK 内部 hash 噪音。）
3. **官方符号包下载**：
   `https://storage.googleapis.com/flutter_infra_release/flutter/<engine_rev>/android-arm64-release/symbols.zip`
   —— 两个版本的 URL 均实测 HTTP 200（约 38 MB）。
4. **符号解出偏移**：符号包内 `libflutter.so` 未 strip，`llvm-nm` 可直接解析：
   - 32 个 `Dart_*` 函数（local 符号 `t`）
   - 4 个 C++ mangled flag 全局（`b`）
   - 偏移与 faee_host.c 写死值逐一吻合（3.11.5 对照验证 32/32 + 4/4）

**结论**：形成闭环 —— 任意 App → 扫 so → 版本+engine rev → 官方符号包 → 自动偏移表。
全部自动化，无需人工逆向，无需改 faee_host.c 的 stage 逻辑。

## 4. 已实现的工具

| 工具 | 作用 | 验证 |
|---|---|---|
| `runtime/engine_probe.py` | 从 stripped so 识别 Dart 版本 / engine rev / 符号包 URL | 3.10.8 与 3.11.5 均正确识别 |
| `runtime/symbol_resolver.py` | 从符号库解析 32 个 Dart API + 4 个 flag 偏移；从 libapp.so 解析 4 个 APP_SYMS | 3.11.5 对照 32/32 + 4/4 + APP_SYMS 4/4 全部与写死值一致 |

**APP_SYMS 也已解决**：AOT `libapp.so` 的 `_kDartVmSnapshotData` 等 4 个符号是**导出的**
（`nm -D` 可查），无需符号包即可解析。BilldDesk 的值（0x4ac0 / 0x226940 / 0x340 / 0x210000）
与 LocalSend（0x4b40 / 0x6b6a40 / 0x340 / 0x6a0000）明显不同，印证必须动态获取。

## 5. 待完成（下一步）

1. 用 `symbol_resolver.py` 解析 3.10.8 符号包，生成 `profiles/billd-arm64.json` 的偏移表
   （符号包下载中，官方 38.4MB，首轮网络中断，正在断点续传）。
2. `NULL_SENTINEL`（0xaea1d0）跨版本定位：符号库中无直接符号，需用 `Object::null()` 序列表或
   从 stripped so 的已知数据结构推导；E15 对象发现阶段可能不依赖它，可后置。
4. 让 host 从 profile 读偏移（唯一需要改 host 的地方，且只改偏移加载部分，不碰 stage 逻辑）：
   - 方案 A：新增环境变量 `FAEE_PROFILE=<path>`，host 启动时读 JSON 覆盖偏移表。
   - 方案 B：生成 `faee_host.c` 的偏移头文件，编译期注入（原文件字节不变）。
5. 跑通 BilldDesk 的 E15 对象发现 + 签名分析。

## 6. 完整闭环已打通（2026-12-02 23:40）

自动解析出的 **BilldDesk 3.10.8 全套偏移**（与 3.11.5 完全不同，证明必须动态获取）：

| 项 | 3.11.5 (LocalSend) | 3.10.8 (BilldDesk) |
|---|---|---|
| Dart_Initialize | 0xa1a72c | 0x9eb23c |
| Dart_Invoke | 0xa2c430 | 0x9fb04c |
| flag_precompiled_mode | 0xaf10b8 | 0xabdae0 |
| flag_interpret_irregexp | 0xaf5170 | 0xac1b80 |
| NULL_SENTINEL | 0xaea1d0 | 0xab6e78 |
| APP_SYMS IsolateSnapshotData | 0x4b40 | 0x4ac0 |
| DART_INIT_FIRST32 | fd7bbaa9... | fe4fbfa9... |

新增工具 **`runtime/host_variant.py`**（守住"不改 faee_host.c"红线）：
- 读 profile + 原 `faee_host.c` → 生成变体 `faee_host_billd.c`，**原文件字节不变**
- 替换 42 项：32 VM_SYMS + 4 APP_SYMS + 指纹 + 3 flag + NULL_SENTINEL(7处) + vm_isolate(2处)
- **fail-closed**：每项先校验基准值，不匹配就拒绝生成（已实测触发一次并修正）
- 变体交叉编译成功（86K ELF aarch64），diff 仅 103 行（正是替换项）

新增 profile **`profiles/billd-arm64.json`**：41 项 offset 全带 applies_to + evidence，
已通过 CLI 加载 + `require_applicability` 校验；跨二进制复用正确抛 `ApplicabilityError`。

**已完成的完整链路**：
```
APK → stripped libflutter.so → engine_probe(版本+engine rev)
    → 官方 symbols.zip → symbol_resolver(32 API+4 flag+指纹+APP_SYMS)
    → billd-arm64.json → host_variant(生成 faee_host_billd.c)
    → clang 编译 → faee_host_billd (aarch64 ELF)
```
全部自动化，人工零介入，无一处写死偏移。

## 7. 真机验证结果（2026-12-02 23:45）—— E15 达成

部署（用 `MSYS_NO_PATHCONV=1` 避免 Git Bash 把 `/data/...` 误转成 Windows 路径）
host 变体 + BilldDesk 的 libflutter.so/libapp.so 到 `/data/local/tmp/faee_billd/`，实测：

**e3 启动链**：
```
[FAEE] Dart_Initialize 指纹校验通过
[FAEE] Dart_Initialize 返回 NULL          <- 成功
[FAEE] Dart_CreateIsolateGroup ... isolate=0xb400007835d74cc0
[FAEE] runnable 达成
```
全部偏移（32 API + 4 flag + NULL_SENTINEL + vm_isolate + 快照）在 Dart 3.10.8 上一次命中。

**e9closure 对象发现**：
```
[E9.3] Closure 实例 529 个，去重 172 个（按 function），SEGV 段 0
[E9.3]   identityHashCode ... prag=0 code=1
[E9.3]   _handleMessage ... lib=dart:isolate
[E9.3]   main(...) ... lib=Rbi
```
→ **对象发现通过**（172 个去重 Closure，含真实函数名与库归属）。

**e10sig 签名分析**：
```
172 个函数签名成功解析（与 172 个去重 Closure 一一对应）
列: name / tparam / impl / fixed / opt / named / VALUE / ntype / ptcid / prag / lib
例: identityHashCode  tparam=0 impl=1 fixed=2 VALUE=1 ptcid=90 lib=?
    main             tparam=0 impl=1 fixed=1 VALUE=0 ptcid=90 lib=Rbi
库分布: dart:core / dart:ui / dart:isolate + BilldDesk 自有业务库
```
→ **签名分析通过**。原始日志：`../analysis/billd_e10sig.log`。

**E15 验收结论**：第二个 App（BilldDesk，Dart 3.10.8）完成对象发现 + 签名分析，
且全程偏移由通用方案自动定位（无一处写死），**跨 Dart 版本通用性得到实证**。
按约定不要求完整调用能力，故 E15 达成。

## 8. 边界与约束（继续遵守）

- 不改 `faee_host.c` 的已验证 stage 逻辑（E1–E13）。
- 不补 AOT 字典、不伪造任何 VM 元数据/签名/kind_tag。
- 所有偏移必须带 `applies_to` + `evidence`，禁止跨二进制照抄。
- `FLAG_interpret_irregexp` 偏移只属对应二进制，跨版本必须重新定位。

> 状态：研究阶段，方案 3 已验证可行，尚未接入 host。E15 未宣布完成。
