"""统一结构化日志：时间戳 / 级别 / 组件 / 消息 / 结构化字段。"""
from __future__ import annotations

import json
import sys
import time
from typing import Any, TextIO

_LEVELS = {"DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40}


class EventLogger:
    def __init__(self, component: str = "faee", stream: TextIO | None = None,
                 json_mode: bool = False, min_level: str = "INFO"):
        self.component = component
        self.stream = stream if stream is not None else sys.stdout
        self.json_mode = json_mode
        self.min_level = _LEVELS.get(min_level, 20)

    def _emit(self, level: str, message: str, fields: dict[str, Any]) -> None:
        if _LEVELS[level] < self.min_level:
            return
        ts = time.strftime("%H:%M:%S")
        if self.json_mode:
            rec = {"ts": ts, "level": level, "component": self.component,
                   "message": message, "fields": fields}
            self.stream.write(json.dumps(rec, ensure_ascii=False) + "\n")
        else:
            extra = ""
            if fields:
                extra = " " + " ".join(f"{k}={v}" for k, v in fields.items())
            self.stream.write(f"[{ts}] [{level:<5}] [{self.component}] {message}{extra}\n")
        self.stream.flush()

    def debug(self, message: str, **fields: Any) -> None:
        self._emit("DEBUG", message, fields)

    def info(self, message: str, **fields: Any) -> None:
        self._emit("INFO", message, fields)

    def warn(self, message: str, **fields: Any) -> None:
        self._emit("WARN", message, fields)

    def error(self, message: str, **fields: Any) -> None:
        self._emit("ERROR", message, fields)


def get_logger(component: str) -> EventLogger:
    return EventLogger(component=component)
