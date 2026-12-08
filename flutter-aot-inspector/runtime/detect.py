"""环境识别：从设备实测信息与 profile 声明对照，不臆造环境。"""
from __future__ import annotations

from typing import Dict

from common.logging import EventLogger, get_logger
from common.result import ExecutionResult
from host.device import DeviceHost


class EnvironmentDetector:
    def __init__(self, host: DeviceHost, profile, logger: EventLogger | None = None):
        self.host = host
        self.profile = profile
        self.logger = logger or get_logger("runtime.detect")

    def detect(self) -> Dict[str, object]:
        return {
            "online": self.host.online(),
            "android_api": self.host.getprop("ro.build.version.sdk"),
            "abi": self.host.getprop("ro.product.cpu.abi"),
            "model": self.host.getprop("ro.product.model"),
            "serial": self.host.serial or "",
        }

    def verify(self, check_binaries: bool = True) -> ExecutionResult:
        """实测环境是否与 profile 一致。差异逐条列出，不静默通过。"""
        r = ExecutionResult(stage="runtime.detect.verify")
        env = self.detect()
        r.data["measured"] = env
        r.add_evidence(f"profile:{self.profile.profile_id}")

        if not env["online"]:
            return r.error("设备不在线")

        target = self.profile.data["target"]
        checks = [
            ("android_api", env["android_api"], str(target.get("android_api", ""))),
            ("abi", env["abi"], target.get("abi", "")),
            ("device_model", env["model"], target.get("device_model", "")),
        ]
        mismatches = []
        for key, measured, expected in checks:
            if expected and str(measured) != str(expected):
                mismatches.append(f"{key}: measured={measured!r} expected={expected!r}")
        r.data["mismatches"] = mismatches

        if check_binaries:
            libdir = target.get("host_lib_dir", "")
            for name in ("libflutter.so", "libapp.so"):
                expected = self.profile.binary_sha256(name)
                if not expected or not libdir:
                    continue
                actual = self.host.file_sha256(f"{libdir}/{name}")
                r.data.setdefault("fingerprints", {})[name] = {
                    "expected": expected, "actual": actual,
                    "match": actual == expected if actual else None,
                }
                if actual and actual != expected:
                    mismatches.append(
                        f"{name} 指纹不匹配: measured={actual} expected={expected}；"
                        "profile 的 offsets 可能不适用"
                    )

        if mismatches:
            for m in mismatches:
                r.error(m)
        else:
            self.logger.info("环境与 profile 一致", id=self.profile.profile_id)
        return r
