# UNIDBG_BASELINE — U1 Task 1 现状审计（2026-12-04）

## 1. Git 状态

- 当前 commit：`bec7623c0bd0729630e9cc09b71994d98bf086cd`（feat(e26): 回放 PP 指向的真实堆对象引用图）
- 分支：`main`；工作区干净（仅本次新增未跟踪的 `docs/`）
- 里程碑状态：**M1 已达成**（E24 App 私有业务函数 ddg 真实语义端到端 18/18），E25 真机快照反序列化、E26 堆对象引用图回放均已 PASS

## 2. 目录树（关键部分）

```
FAEE_P0/
├── flutter-aot-inspector/        # 正式工程（Python）
│   ├── discovery/                # 函数发现
│   ├── execution/                # FAE 引擎（target_function.json、模块化）
│   ├── runtime/                  # 部署/画像/host_variant/symbol_resolver
│   │   ├── faee_host.c           # ⛔ 真机宿主源码，禁止修改
│   │   ├── faee_host_billd.c     # ⛔ BilldDesk 适配宿主，禁止修改
│   │   └── stages/               # 注入 stage
│   ├── sandbox/                  # ✅ 现有 Unicorn Sandbox（不得覆盖）
│   ├── profiles/                 # 版本画像
│   ├── analysis/ validation/ tests/ docs/
├── unicorn_poc/                  # 实验 E16–E26、P0–P7 代码与输出
│   ├── fae_engine.py             # FAE 引擎
│   ├── e21_dump_decode.py … e26_graph_replay.py
│   ├── e25_out/ e26_out/         # 真机快照 dump
├── host/faee_host/               # host 构建产物（build.sh、faee_host.c）
├── analysis/                     # 各 App / 版本分析工件（含 libapp.so 副本）
├── apk/                          # 测试 APK（LocalSend 1.19.0）
├── scripts/ extract/ releases/ docs/
```

## 3. 不可修改文件清单

| 文件 | 理由 |
| --- | --- |
| `host/faee_host/faee_host.c`、`flutter-aot-inspector/runtime/faee_host*.c` | 硬性原则 3 |
| `flutter-aot-inspector/sandbox/` | 现有 Unicorn Sandbox，不得覆盖 |
| `flutter-aot-inspector/`（Python CLI 全部） | 破坏现有 CLI |
| `unicorn_poc/e*_out/`、实验脚本 | 历史实验证据，只读复用 |

## 4. 现有 Dump 格式（U3 将直接复用）

- **E25 真机快照**：`unicorn_poc/e25_out/`，schema `e25.snapshot/v1`
  - `e25_meta.txt`：真机偏移（bias_app/bias_flutter/heap_base）、寄存器基址（x21/x26 PP、x27 THR、x15_sp）、各段长度（pp=0x20000、dispatch=0x20000、thr=0x200）
  - 二进制段：`e25_pp.bin` / `e25_dispatch.bin` / `e25_thr.bin`
- **E26 对象引用图**：`unicorn_poc/e26_out/`，schema `e26.objectgraph/v1`
  - `e26_objects.bin`（9200 条对象记录，457,680 字节，含 cid 直方图）、`e26_index.tsv`、`e26_report.json`（7/7 PASS：pp_heap_refs_resolved、pp_getters_resolve_graph、dispatch_still_works 等）
- 注意：该 dump 采集自 **BilldDesk**（`analysis/billd/lib/arm64-v8a/libapp.so`，sha256 `6bed9441…`），地址为真机绝对地址 + 偏移记录；LocalSend 快照另有对应输出。

## 5. 已有功能清单（Unidbg 侧可复用的输入）

1. ELF/AOT 工件提取（E1）与多版本对象发现（E14–E16，5 版本跨 Dart 识别矩阵）
2. 第二 App（BilldDesk Dart 3.10.8）通用加载方案（E15 / P4 crossapp_loader）
3. 真机函数执行、断点/条件断点/Trace/改寄存器/重复调用（E23、P0–P7）
4. 真机 PP/dispatch/THR/堆对象 dump 与离线反序列化（E25/E26）
5. Unicorn Sandbox 闭环（E21/E22）：真机 dump → Unicorn decode/执行
6. Python CLI 子命令（`sandbox` 等，v1.1.0）

## 6. Java / Maven 环境

- JDK 21.0.1 LTS（Oracle，`D:\jdkwenjian`）✅ 满足 Unidbg 要求（≥ Java 8，建议 11/17/21）
- Maven 3.9.5（`D:\apache-maven-3.9.5-bin`）✅
- 结论：**U1 Task 3（建 faee-unidbg Maven 子项目）可直接开工**

## 7. 改造前基准

- E26 回归：7/7 PASS（`e26_report.json`）
- E24 业务函数端到端：18/18 PASS（M1）
- Unidbg 侧改造验收基线：以上回归在后续任何阶段都不得破坏；每阶段完成后重跑 `python -I unicorn_poc/e26_graph_replay.py` 类脚本确认。

## 8. 下一步

Task 2：Unidbg 技术调研 → `docs/UNIDBG_API_MAP.md`
