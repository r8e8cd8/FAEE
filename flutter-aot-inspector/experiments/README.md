# 实验基线索引

**这里不存放实验代码与原始日志，只登记指针。** 原始实验资产保留在仓库根目录：

| 资产 | 路径 | 说明 |
|---|---|---|
| 实验记录 | `../实验记录.md` | E1–E13 完整记录、源码依据、可复现命令 |
| agent 源码（冻结） | `../host/faee_host/faee_host.c` | E1–E13 累积，169KB，**一行不改** |
| 原始日志 | `../host/*_raw.log`、`../host/e13_*.log` | 逐次实验 stdout/stderr |
| LLDB 取证脚本与会话 | `../host/lldb/` | E12 P0 调用栈、flag 实验 |
| 实验脚本 | `../scripts/` | E1–E4 Python 分析脚本 |
| VM 参考源码 | `../host/ref/` | Dart 3.11.5 源码 / 偏移实测 / 反汇编工具 |
| LocalSend 源码参照 | `../host/ref/localsend_src/` | 上游稀疏克隆，不入库 |

## 为什么分离

用户原则：**原有实验代码是证据基线，正式项目是工程化实现，两者暂时不要混在一起。**

- 不为整理代码重构 `faee_host.c`；其 stage 行为已被 E6/E8.1/E9.1/E11 回归锁定。
- 工程层通过 `agent/bridge.py` 按 stage 调用，不改 agent 逻辑。
- 基线 commit：`c56f341`（E10+E11 稳定基线）、`66fd151`（E13 当前 HEAD）。

## 证据映射

详见 `baseline_manifest.json`。每条能力 → 实验编号 → commit → 原始日志。
