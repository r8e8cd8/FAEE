# 闲鱼 2.19.6：官方符号包与 APK 内 SO 不对齐（U11 通用性边界）

> 记录日期：2026-12-05。结论：**闲鱼关卡 A 未通过**，不是配置 bug，也不是伪造通过。
> 这是"官方 symbols.zip 偏移能否移植到 APK 内 SO"这一前提首次失效的实测案例。

## 1. 做了什么

按计划阶段 4 验证第 4 个 App（闲鱼 v7.23.61，Dart 2.19.6）能否复用 U11 执行链：

- `gen_probe_config.py` 补 `闲鱼 2.19.6 -> 7`（`dart_api.h` 官方宏
  `DART_INITIALIZE_PARAMS_CURRENT_VERSION (0x00000007)`，非猜值）。
- Dart 2.19.6 无 DLRT 机制、无 `__aarch64_have_lse_atomics`：这 4 个字段按既有降级口径
  写 0，消费方跳过，不中断配置生成、不伪造地址。
- 从官方 `symbols_2.19.6.zip` 解压的符号化 `libflutter.so` 生成
  `flutter-aot-inspector/profiles/idlefish-arm64.vm.json`（32 个 VM API、4 个 snapshot、
  3 个 flag、null sentinel、sha256 均来自符号表/ELF）。
- 新增 `U11IdlefishRuntimeTest`：断言配置正确 + 已知阻塞可复现（**不是通过证明**）。

## 2. 实测结果

```
[u11-idlefish] 已知阻塞，关卡 A 实测: 关卡A passed=false returned=true blocker=NONE
  svc=0 errorPtr=0xffffffffffffffff error=(无法读取错误串)
```

`Dart_Initialize` 立即返回 -1，**零 syscall**，根本没进入 VM 初始化路径。

## 3. 根因证据

| 证据 | 符号化 SO（官方 symbols.zip） | APK 内 SO（实际加载） |
|---|---|---|
| 大小 | 153,387,416 B | 10,075,352 B |
| sha256 | `980382d6…` | `4c86fb02…`（与 profile 一致） |
| `Dart_Initialize@0x818a90` 反汇编 | `stp x30,x19,[sp,#-0x10]!` / `cbz x0` / `ldr w8,[x0]` / `cmp w8,#0x7` → `Dart::Init` | `cbnz w10,0x818a84` / `b` / `clrex` / `bl` / `ret`，是**另一个函数的中间** |
| 版本错误字符串 vaddr | `0x124336` | `0x125091`（差 `0xd5b`） |

结论：两者都自称 Dart 2.19.6，但是**不同构建、代码段布局不同**。符号表给出的
`Dart_Initialize` 地址对符号化 SO 有效，对 APK 内 SO 无效；按该地址跳转等于跳进任意代码。
指纹校验（`verifyInitFingerprint`）因此必然不符，是这一错位的最直接证据。

## 4. 边界与后续

- **不宣称闲鱼可用**：关卡 A 未通过，关卡 B / 函数级调用更未做。
- **不修改偏移凑结果**：把首 32 字节换成 APK SO 的实测值后重试，Gate A 仍为 -1/svc=0，
  证明问题不是指纹，而是整套符号地址不可移植。配置已恢复为生成器原值。
- **通用性真实边界**：此前 3 个 App（Billd 3.10.8 / LocalSend 3.11.5 / eBay 3.6.2）
  的官方符号包与 APK SO 对齐，闲鱼是首个反例。"给任意 Flutter App 一个函数地址即可执行"
  的前提——**符号源与被测二进制同构建**——必须显式校验，指纹校验就是这道闸门。
- 后续若要支持此类 App，需要做 stripped SO 的符号恢复/二进制匹配（成本远高于换 profile），
  或由 App 侧提供同构建符号；当前不作为承诺。

## 5. 复现

```bash
# 符号中间文件（NDK r28.2）
NDK=/d/androidsdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin
"$NDK/llvm-nm.exe" -C -n --defined-only analysis/idlefish_autobuild/symbolized/libflutter.so \
  > analysis/idlefish_autobuild/idlefish_nm.txt
"$NDK/llvm-readelf.exe" --dyn-syms -W analysis/idlefish/lib/arm64-v8a/libapp.so \
  > analysis/idlefish_autobuild/idlefish_dyn.txt

# .vm.json 由 gen_probe_config.py 的 --idlefish-* 参数生成，不手改
cd faee-unidbg && mvn -o -Dtest=U11IdlefishRuntimeTest test
```
