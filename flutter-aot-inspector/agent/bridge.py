"""faee_host agent 二进制调用封装（只读薄封装，不改 agent 逻辑）。

唯一与 faee_host 进程交互的地方。上层模块只见 ExecutionResult，不见命令行与 adb。
"""
from __future__ import annotations

import re
import shlex
import time
from typing import Dict, List

from common.logging import EventLogger, get_logger
from common.result import ExecutionResult, STATUS_FAILED, STATUS_OK
from host.device import DeviceHost, ShellResult

PASS_MARKS = ("E6-PASS", "E8.1-PASS", "E9.1-PASS", "E9.3b-PASS", "E13multi-PASS")


class AgentBridge:
    def __init__(self, host: DeviceHost, profile, logger: EventLogger | None = None):
        self.host = host
        self.profile = profile
        self.logger = logger or get_logger("agent.bridge")

    def _build_command(self, stage: str, args: List[str],
                       env_flags: Dict[str, bool] | None) -> str:
        parts = []
        for key, val in (env_flags or {}).items():
            if val:
                parts.append(f"{key}=1")
        binary = self.profile.data.get("agent", {}).get("binary", "")
        lib_dir = self.profile.data.get("target", {}).get("host_lib_dir", "")
        if not binary or not lib_dir:
            raise ValueError("profile 缺少 agent.binary 或 target.host_lib_dir")
        parts += [binary, lib_dir, stage]
        parts += [shlex.quote(str(a)) for a in args]
        return " ".join(parts)

    def run_stage(self, stage: str, *args: str,
                  env_flags: Dict[str, bool] | None = None,
                  timeout: int = 180) -> ExecutionResult:
        """执行一个 agent stage。stage 名必须在 profile.agent.stages 中登记。"""
        registered = self.profile.data.get("agent", {}).get("stages", {})
        if stage not in registered:
            return ExecutionResult.failure(
                f"agent.{stage}",
                f"未登记的 stage（profile.agent.stages 无此项）：{stage}",
            )
        if env_flags and "FAEE_IRREGEXP" in env_flags:
            # 强制走 profile 的 flag 配置，避免调用方硬编码偏移
            cap = self.profile.capability("regexp_interpret_config")
            if env_flags["FAEE_IRREGEXP"] and cap not in ("verified", "limited"):
                return ExecutionResult.failure(
                    f"agent.{stage}",
                    f"profile 声明 regexp_interpret_config={cap}，不允许开启该 flag",
                )

        cmd = self._build_command(stage, list(args), env_flags)
        self.logger.debug("下发 stage", stage=stage, args=args)
        started = time.time()
        try:
            r: ShellResult = self.host.shell(cmd, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - 设备层异常统一转结果
            return ExecutionResult.failure(f"agent.{stage}", f"设备调用失败: {exc}")

        elapsed = int((time.time() - started) * 1000)
        out = r.output
        result = ExecutionResult(stage=f"agent.{stage}", duration_ms=elapsed)
        result.data = {
            "command": cmd,
            "returncode": r.returncode,
            "stdout": r.stdout,
            "stderr": r.stderr,
        }
        result.data["pass_marks"] = [m for m in PASS_MARKS if m in out]

        if r.returncode != 0:
            result.status = STATUS_FAILED
            result.errors.append(f"agent 退出码 {r.returncode}")
            if "unreachable code" in out or "object.cc: 9223" in out:
                result.data["abort_reason"] = "object.cc:9223 UNREACHABLE (RegExp AOT 边界)"
        else:
            result.status = STATUS_OK

        result.add_evidence(f"profile:{self.profile.profile_id}")
        return result

    @staticmethod
    def parse_e13_fields(output: str) -> Dict[str, object]:
        """解析 [E13] 字段解码输出。只取真实打印出的值，缺失即 None。"""
        fields: Dict[str, object] = {
            "category": None, "scopes": None, "breaking": None, "text": None,
        }
        m = re.search(r'\[E13\] text="([^"]*)" \(len=(\d+), cid=(\d+)\)', output)
        if m:
            fields["text"] = m.group(1)
            fields["text_len"] = int(m.group(2))
        m = re.search(r"\[E13\] breaking=(\d+) .*value_byte=(\d+)", output)
        if m:
            fields["breaking"] = int(m.group(1))
        # category 的 index 是 int32 原始值（0/1/2/3/4），不是 SmI<<1。
        # 必须从 slots 行的 +0x08 原始 hex 读取：agent 的 "SmI=" 行只在偶数时打印，
        # 且打印的是 value>>1（会把 other=4 误读成 2），不可作为语义来源。
        m = re.search(r"\[E13\] category cid=\d+ slots:.*?\+0x08=0x([0-9a-fA-F]+)", output)
        if m:
            fields["category"] = int(m.group(1), 16)
        m = re.search(r"\[E13\] scopes cid=\d+ len=(\d+)", output)
        if m:
            fields["scopes_len"] = int(m.group(1))
        scopes = []
        for sm in re.finditer(r'\[E13\]   scopes\[(\d+)\] .* str="([^"]*)"', output):
            scopes.append((int(sm.group(1)), sm.group(2)))
        # GrowableObjectArray 底层 Array 可能有容量余量（多余槽为 null），
        # 必须以 GrowableObjectArray.length 为准，与 E13 记录一致。
        slen = fields.get("scopes_len")
        if slen is not None:
            scopes = [(i, v) for i, v in scopes if i < slen]
        fields["scopes_items"] = [v for _, v in sorted(scopes)]
        fields["scopes"] = list(fields["scopes_items"])
        return fields

    @staticmethod
    def parse_found_signature(output: str) -> str | None:
        """解析 Found: <signature> 权威签名行。"""
        m = re.search(r"^Found:\s*(.+)$", output, re.MULTILINE)
        return m.group(1).strip() if m else None
