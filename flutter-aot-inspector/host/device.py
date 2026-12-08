"""adb 设备封装。只负责连接与命令下发，不知道任何 Dart/VM 概念。"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from typing import List

from common.logging import EventLogger, get_logger


@dataclass
class ShellResult:
    command: str
    stdout: str
    stderr: str
    returncode: int

    @property
    def output(self) -> str:
        return (self.stdout or "") + (self.stderr or "")

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class DeviceHost:
    def __init__(self, adb: str = "adb", serial: str | None = None,
                 logger: EventLogger | None = None):
        self.adb = adb
        self.serial = serial
        self.logger = logger or get_logger("host.device")

    def _base(self) -> List[str]:
        cmd = [self.adb]
        if self.serial:
            cmd += ["-s", self.serial]
        return cmd

    def _run(self, args: List[str], timeout: int = 120) -> subprocess.CompletedProcess:
        return subprocess.run(args, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout)

    def devices(self) -> List[dict]:
        cp = self._run([self.adb, "devices", "-l"])
        out = []
        for line in (cp.stdout or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                info = {"serial": parts[0]}
                for p in parts[2:]:
                    if ":" in p:
                        k, v = p.split(":", 1)
                        info[k] = v
                out.append(info)
        return out

    def online(self) -> bool:
        if self.serial:
            return any(d["serial"] == self.serial for d in self.devices())
        return bool(self.devices())

    def getprop(self, key: str) -> str:
        cp = self._run(self._base() + ["shell", "getprop", key])
        return (cp.stdout or "").strip()

    def shell(self, command: str, timeout: int = 120) -> ShellResult:
        """command 作为单个字符串传给设备端 shell（需引号时由调用方处理）。"""
        args = self._base() + ["shell", command]
        cp = self._run(args, timeout=timeout)
        return ShellResult(command=command, stdout=cp.stdout or "",
                           stderr=cp.stderr or "", returncode=cp.returncode)

    def push(self, local: str, remote: str) -> ShellResult:
        cp = self._run(self._base() + ["push", local, remote])
        return ShellResult(command=f"push {local} {remote}", stdout=cp.stdout or "",
                           stderr=cp.stderr or "", returncode=cp.returncode)

    def forward(self, local_port: int, remote_port: int) -> ShellResult:
        cp = self._run(self._base() + ["forward", f"tcp:{local_port}", f"tcp:{remote_port}"])
        return ShellResult(command=f"forward tcp:{local_port} tcp:{remote_port}",
                           stdout=cp.stdout or "", stderr=cp.stderr or "",
                           returncode=cp.returncode)

    def file_sha256(self, remote: str, timeout: int = 120) -> str | None:
        """设备端 sha256sum；不可用时返回 None（不伪造结果）。"""
        r = self.shell(f"sha256sum {remote}", timeout=timeout)
        if not r.ok:
            return None
        m = re.match(r"^([0-9a-f]{64})\s", r.stdout.strip())
        return m.group(1) if m else None
