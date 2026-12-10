# 算法形态还原分析过程（脱敏演示）

> 仅用于技术演示。应用名称、包名、版本、设备、路径和原始参数均已脱敏。
> 本报告只记录**分析过程与当前边界**，不宣称逆出完整 AES/SM3/RSA 实现。

## 1. 输入与目标

### 1.1 运行时输入

使用公开文章中给出的 `encData` 值作为唯一运行时输入。该值在原文中被作者截断：

```text
0b/3mMo5VcwmmB+kBXR6tCZ24QWmendkcH8m0YIHs480sWU0QW2EBNyQjOLCup7ieZXHBzDYy+EyFCQ1TfJudJuEkfsYDSAtFYL8RxOhbARbs/58xaOJXUGljd+QtGainfvrw+QX5gOBUNcjzlZJh/kfz9/AycfjzW3NbegRa+BjGNRuL9Wvog2uzh/CIL8u2c4m20RtzMClzzWdQBLO7BKJ3deYUQ7vJFHx0uUkT789LBFqimIv7G1vnFpImiMf9bRuDXDhoQ1NctHy4k6DCpExydq1+DSI0eF6NHxMTXa/wYq7w5iuHLEpEABNBQ82P+ixE/o/FljzIGQkf8+lHpRQrwNp4jxVGnx0wX9czoKc76yoC0wqlFEoBQgZ8nkwDO2dLRUzV2gOciM4lcUqI9fNXv2nPPI2urKJgXs1s0ybBmtGE39/KlywyfdnJvc8advnWpaWsXcm7P0uUXCrkATMX9IFpLqNC9e8XCQVHy/RcqVL6u87pHpiPka4Tlq+zLHBmjIU3GylecFO0azigKH/XGdKJxPUqhoXEOoHvuQojM5Y1PSpxrGegJH4HaFotcS/hnvq6g9xcHjVvk/cZ1oko+XIvsR5Ys46l5ojm31bmZSIGfseJqGGBpBxwZRdv2SItIoLQJiBWIlqJiHVUjQHzcqk2uKl/bykj8nIcYgT8FNDug1V2BH6ykW7ff7Nj+QzQtERrAtCamLOX......这里太长了省略......TkI6sKEkH+K2cbei3SKChigC/UpNwbf0sYVplshbvMkfP2E=
```

用途：**只作为触发输入**。由于中间被截断，不能作为完整密文做结果级 replay。

### 1.2 不作为前置的知识

以下来自公开文章，但**没有作为分析输入**：

```text
key/IV 值
算法名 AES/CBC/PKCS7
调用链 StorageService → substring → Encrypter.decrypt64
函数入口地址 0x484308 / 0x48436c / 0x48441c / 0x4ac39c
```

它们只能作为后续对答案的参考。

## 2. 样本接入

样本已通过 FAEE 一键接入：

```text
profile_builder: PASS
llvm-nm: PASS
llvm-readelf: PASS
vm.json: PASS
reverse: PASS
U11GenericGateTest: PASS
```

产物包含：

```text
flutter-aot-inspector/profiles/<profile-id>.json
flutter-aot-inspector/profiles/<profile-id>.vm.json
analysis/<profile-id>_autobuild/
extract/reverse/functions_candidates.json
```

这说明样本能被 FAEE 正确解析并加载，具备后续 AOT 分析前置条件。

## 3. 独立候选发现

从脱机反编译候选中，独立发现以下标识符（偏移为 isolate snapshot data 内偏移，不是函数入口地址）：

| 标识符 | 快照数据偏移 |
|---|---|
| `encData` | `0x91071` |
| `StorageService` | `0x518ef` |
| `decrypt64` | `0x3d90d` |
| `decryptBytes` | `0x711b6` |
| `Encrypter` | `0xd5313` |
| `Base64Codec` | `0x907a3` |

结论：在不引用文章结论的前提下，FAEE 能从 AOT 快照中独立找到与加密/解密业务链相关的候选集合。

## 4. 字符串层次归属

对 APK 内所有文件做静态扫描：

| 字符串 | 出现位置 | 结论 |
|---|---|---|
| `encData` | `libapp.so` | Dart 业务层字段 |
| `StorageService` / `decrypt64` / `Encrypter` / `Base64Codec` | `libapp.so` | Dart AOT 候选标识符 |
| `AES/CBC/PKCS7` | `classes.dex` | 算法名在 Java/native 边界，不在 Dart 字符串池 |
| key/IV 明文 | 未在任何静态文件中出现 | key/IV 为运行时派生，不是静态常量 |

这一层很重要：如果只看 `libapp.so`，会误以为算法名和 key 都不存在；实际它们分别位于 Java 层和运行时对象构造过程。

## 5. 交叉引用特征

对 `.text` 做 `ADRP + ADD` 直接引用扫描：

```text
扫描指令数: 1,568,944
encData: 0
StorageService: 0
decrypt64: 0
decryptBytes: 0
Encrypter: 0
Base64Codec: 0
```

结论：这些标识符不是通过普通 PC 相对寻址直接引用，而是通过 Dart AOT 对象池（例如 `x27` 相关间接加载）引用。这正是通用字符串 xref 工具在 Flutter AOT 上失效、而 FAEE 需要解析快照/对象池的原因。

## 6. 当前分析结论

在不使用文章结论作为前置的前提下，FAEE 已独立完成：

1. 样本接入与环境校验；
2. AOT 快照候选函数/标识符还原；
3. 加密业务相关候选集合定位；
4. 字符串层次归属判断：
   - Dart 层：`encData`、`Encrypter`、`decrypt64`、`Base64Codec`；
   - Java 层：`AES/CBC/PKCS7`；
   - 运行时派生：key/IV；
5. Dart AOT 对象池间接引用特征确认。

## 7. 当前边界

必须明确：

```text
未完成：完整算法实现还原
未完成：key/IV 值的独立动态获取
未完成：结果级 replay（输入被文章截断）
未完成：decrypt64 实例方法直接调用
```

本报告证明的是：

> FAEE 能在不使用公开结论作为输入的前提下，独立定位 Flutter AOT 中的加密业务候选、字符串层次和对象池引用特征，为后续 debugger 动态分析提供入口。

不证明：

> FAEE 已独立逆出 AES/CBC/PKCS7 完整实现，或已独立取得 key/IV。

## 8. 不采用文章结论的补充分析

### 8.1 文章地址（仅作为输入来源，不作为结论来源）

```text
https://bbs.kanxue.com/thread-291181-1.htm
https://cn-sec.com/archives/5264017.html
```

正文中的 `encData` 被作者截断，因此只作为触发输入，不作为结果真值。

### 8.2 Java 层 AES 字符串归属

对 APK 做 apktool 反编译后，`AES/CBC/PKCS7Padding` 唯一出现在：

```text
smali/e1/a.smali:115
```

该类是响应流包装器：

```text
Le1/a
  fields:
    a: Lw0/f          原始响应源
    b: [B             key
    c: [B             iv
    d: CipherInputStream

  method r():
    Cipher.getInstance("AES/CBC/PKCS7Padding")
    new SecretKeySpec(b, "AES")
    new IvParameterSpec(c)
    cipher.init(Cipher.DECRYPT_MODE, key, iv)
    new CipherInputStream(...)
```

构造调用来自：

```text
smali/e1/n.smali:4339-4343
```

其中：

```text
key = ((Le1/f)v1).a.get(null)     // LinkedHashMap<Uri,[B>
iv  = Le1/j.f(f1/d$d.h)           // 字符串转字节
```

这个类按 URI 缓存 key，属于媒体流/响应流解密包装器。  
**结论：它不能作为 `encData` 业务解密链的证据。**

### 8.3 Dart AOT 中的 PointyCastle 痕迹

在 `libapp.so` 中发现以下类名/标识符字符串：

| 字符串 | 出现次数 |
|---|---:|
| `SM3Digest` | 2 |
| `AESEngine` | 2 |
| `CBCBlockCipher` | 5 |
| `PKCS7Padding` | 1 |
| `KeyParameter` | 1 |
| `Encrypted` | 6 |
| `Encrypted.fromBase64` | 存在 |
| `Encrypted.fromUtf8` | 存在 |

但进一步检查标准常量：

```text
SM3 IV 8 个字: 全部 0 命中
SM3 T0/T1:     全部 0 命中
AES S-box:     0 命中
```

因此这些字符串更可能是 AOT 快照中保留的类名/元数据，不能证明对应的可执行算法体仍在二进制中。

**结论：不能把这些类名痕迹当作“已还原 SM3/AES 实现”的证据。**

### 8.4 修正后的总体判断

当前独立分析只能证明：

```text
业务候选标识符存在
字符串层次可归属
Java 层 AES 是媒体流包装器，不是 encData 链
Dart AOT 中有 PointyCastle 类名痕迹，但没有可执行常量锚点
标识符通过对象池间接引用
```

不能证明：

```text
encData 的具体解密算法体在 libapp.so 中仍可执行
SM3Digest / AESEngine 是活跃算法实现
key/IV 的具体值
结果级 replay
```

## 9. 下一步（本次不做）

如果要继续到动态算法还原，需要补的是 debugger 环境而非算法知识：

```text
1. 以候选标识符为锚点定位函数入口
2. 在 decrypt64/decryptBytes 附近下断点
3. 用截断密文作为触发输入观察 Base64/AES 调用路径
4. 从运行时对象字段读取 key/IV
5. 再与公开文章结论对照
```

该阶段属于“实例方法 + 运行时对象现场”能力，不包含在当前结论中。
