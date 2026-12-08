"""Runtime Profile 加载与校验。

关键约束：offsets 每项必须带 applies_to；跨二进制复用而未更新标注必须被拒绝。
这是把 FLAG_interpret_irregexp 的 0xaf5170 从「硬编码」变成「环境能力描述」的核心。
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List

from common.logging import EventLogger, get_logger


class ApplicabilityError(RuntimeError):
    """偏移适用边界不匹配：禁止跨二进制复用。"""
    pass


class ProfileError(RuntimeError):
    pass


def _parse_int(value: Any) -> int:
    if isinstance(value, bool):
        raise ProfileError("bool 不是合法偏移值")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", s):
            return int(s, 16)
        if re.fullmatch(r"-?\d+", s):
            return int(s, 10)
    raise ProfileError(f"无法解析偏移值: {value!r}")


class RuntimeProfile:
    def __init__(self, data: Dict[str, Any], source: str = "",
                 logger: EventLogger | None = None):
        self.data = data
        self.source = source
        self.logger = logger or get_logger("runtime.profile")
        self.profile_id = data.get("profile_id", "")
        if not self.profile_id:
            raise ProfileError("profile 缺少 profile_id")
        for key in ("app", "target", "runtime", "offsets", "capabilities", "evidence"):
            if key not in data:
                raise ProfileError(f"profile 缺少必需块: {key}")

    @property
    def abi(self) -> str:
        return self.data["target"].get("abi", "")

    @property
    def precompiled(self) -> bool:
        return bool(self.data["runtime"].get("precompiled", False))

    def offset(self, name: str) -> int:
        """取偏移数值。不做适用性判断——调用方需用 offset_applies_to 显式确认。"""
        entry = self.data["offsets"].get(name)
        if entry is None:
            raise ProfileError(f"profile 未登记 offset: {name}")
        if not isinstance(entry, dict) or "value" not in entry:
            raise ProfileError(f"offset {name} 结构非法")
        return _parse_int(entry["value"])

    def offset_applies_to(self, name: str) -> str:
        entry = self.data["offsets"].get(name)
        if not isinstance(entry, dict):
            raise ProfileError(f"profile 未登记 offset: {name}")
        tag = entry.get("applies_to")
        if not tag:
            raise ProfileError(f"offset {name} 缺少 applies_to（禁止使用无边界标注的偏移）")
        return tag

    def require_applicability(self, name: str, binary_hint: str) -> int:
        """校验偏移适用边界。binary_hint 必须出现在 applies_to 中，否则拒绝。"""
        tag = self.offset_applies_to(name)
        if binary_hint not in tag:
            raise ApplicabilityError(
                f"offset {name} 标注适用于 '{tag}'，与当前二进制 '{binary_hint}' 不匹配；"
                "禁止跨二进制复用，请重新定位并更新 profile"
            )
        return self.offset(name)

    def capability(self, name: str) -> str:
        status = self.data["capabilities"].get(name)
        if status is None:
            return "untested"
        return status

    def binary_sha256(self, name: str) -> str | None:
        b = self.data["runtime"].get("binaries", {}).get(name)
        return b.get("sha256") if isinstance(b, dict) else None

    def stages(self) -> Dict[str, str]:
        return dict(self.data.get("agent", {}).get("stages", {}))

    def summary(self) -> str:
        rt = self.data["runtime"]
        tg = self.data["target"]
        return (f"{self.profile_id}: {self.data['app']['name']} | "
                f"Android {tg.get('android_api')} {tg.get('abi')} | "
                f"Dart {rt.get('dart_vm')} precompiled={rt.get('precompiled')} | "
                f"status={self.data['evidence'].get('status')}")


class ProfileLoader:
    def __init__(self, profiles_dir: str | os.PathLike | None = None,
                 logger: EventLogger | None = None):
        self.profiles_dir = Path(profiles_dir) if profiles_dir else (
            Path(__file__).resolve().parent.parent / "profiles"
        )
        self.logger = logger or get_logger("runtime.profile")

    def list_profiles(self) -> List[str]:
        # .vm.json 是给 Java 侧 VmOffsets 用的 U11 配置，不是 runtime profile；
        # dart_thread_offsets.json 等也是配置文件，不是 runtime profile。
        # 只枚举真正带 profile_id 和 offsets 块的 JSON，避免自检误报。
        ids: List[str] = []
        for path in self.profiles_dir.glob("*.json"):
            if path.name.endswith(".vm.json"):
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                # 损坏的 JSON 不静默吞掉：交给 load() 在自检里报错。
                ids.append(path.stem)
                continue
            if isinstance(data, dict) and "profile_id" in data and isinstance(data.get("offsets"), dict):
                ids.append(path.stem)
        return sorted(ids)

    def load(self, profile_id: str) -> RuntimeProfile:
        path = self.profiles_dir / f"{profile_id}.json"
        if not path.exists():
            raise ProfileError(f"profile 不存在: {path}")
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        prof = RuntimeProfile(data, source=str(path), logger=self.logger)
        # 加载时即校验所有 offset 都有适用边界
        for name, entry in data["offsets"].items():
            if not isinstance(entry, dict) or not entry.get("applies_to"):
                raise ProfileError(f"offset {name} 缺少 applies_to（{path}）")
            if not entry.get("evidence"):
                raise ProfileError(f"offset {name} 缺少 evidence（{path}）")
        self.logger.info("profile 已加载", id=prof.profile_id,
                         offsets=len(data["offsets"]), source=str(path))
        return prof
