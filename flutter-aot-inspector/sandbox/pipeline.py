"""Sandbox 流水线：真机 dump → 离线 decode → Unicorn 重放 → 报告（E21/E22 的工程化封装）。

四阶段各有独立状态；任一阶段失败即停，后续阶段 skipped（带阻断原因）。
passed 仅当全部 dump 都通过 decode 与重放两组比对。失败绝不输出"看似成功"的结果。
不改 agent 基线、不碰对象内存、不伪造字段。
"""
from __future__ import annotations

import hashlib
import json
import shlex
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional

from common.logging import EventLogger, get_logger
from common.result import ExecutionResult
from .decode import (DEFAULT_PROBES, DumpError, decode_string, normalize_truth,
                     parse_dump, to_stage_arg)
from .replay import Replayer, ReplayError

STAGES = ("deploy", "dump", "decode", "replay")
DUMP_STAGE = "e21dump"
LIMITS = [
    "仅解码 OneByteString(cid=94)/TwoByteString(cid=95)；其他对象需按各自布局扩展",
    "重放的是真实 PP getter 机器码，不是业务函数；不等于通用快照反序列化",
    "对象被重定位到沙箱地址，数据 bytes 原样来自真机 dump",
]


class SandboxPipeline:
    def __init__(self, profile, host, logger: Optional[EventLogger] = None,
                 out_dir: Optional[Path] = None):
        self.profile = profile
        self.host = host
        self.logger = logger or get_logger("sandbox")
        self.out_dir = Path(out_dir) if out_dir else None
        self.steps: Dict[str, ExecutionResult] = {}

    # -- helpers -------------------------------------------------------
    def _skipped(self, stage: str, blocker: str) -> ExecutionResult:
        r = ExecutionResult.skipped(stage, f"blocked by {blocker}")
        r.data["blocker"] = blocker
        return r

    def _save(self, name: str, content: str):
        if self.out_dir:
            self.out_dir.mkdir(parents=True, exist_ok=True)
            (self.out_dir / name).write_text(content, encoding="utf-8")

    @staticmethod
    def libapp_sha256(path: Path) -> str:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()

    def check_libapp(self, path: Path) -> Dict:
        """libapp.so 必须与 profile 记录的 sha256 一致（禁止跨二进制重放）。"""
        want = self.profile.binary_sha256("libapp.so")
        got = self.libapp_sha256(path)
        if not want:
            raise ReplayError(f"profile 未记录 libapp.so sha256，无法确认 {path} 属于该 App")
        if want != got:
            raise ReplayError(
                f"libapp.so 与 profile 不匹配: 文件 {got[:12]}…, profile {want[:12]}…；"
                "请用 `profile-build` 从同一 APK 重新生成 profile"
            )
        return dict(path=str(path), sha256=got)

    # -- stages --------------------------------------------------------
    def stage_deploy(self, deploy_fn: Optional[Callable[[], Dict]]) -> ExecutionResult:
        r = ExecutionResult("deploy")
        if deploy_fn is None:
            r.data["skipped"] = "未要求重新部署，使用设备上已有的 host"
            return r
        try:
            res = deploy_fn()
        except Exception as exc:  # noqa: BLE001 - 部署层异常统一转结果
            return r.error(f"部署失败: {exc}")
        if not res.get("ok"):
            return r.error("部署失败: " + json.dumps(res, ensure_ascii=False, default=str)[-1500:])
        r.data["steps"] = res.get("steps", [])
        return r

    def stage_dump(self, texts: List[str], from_dumps: Optional[List[Path]],
                   remote_dir: str, timeout: int = 180) -> ExecutionResult:
        r = ExecutionResult("dump")
        cases: List[Dict] = []
        if from_dumps:
            for p in from_dumps:
                try:
                    d = parse_dump(Path(p).read_text(encoding="utf-8", errors="replace"),
                                   source=Path(p).name)
                except DumpError as e:
                    return r.error(f"{p}: {e}")
                cases.append(d)
            r.data.update(cases=cases, source="recorded")
            return r
        if self.host is None or not self.host.online():
            return r.error("设备不在线（`adb devices` 为空），无法真机 dump；"
                           "离线复核已有 dump 请用 --from-dump")
        for i, text in enumerate(texts):
            cmd = f"{remote_dir}/faee_host {remote_dir} {DUMP_STAGE} {shlex.quote(to_stage_arg(text))}"
            started = time.time()
            try:
                sh = self.host.shell(cmd, timeout=timeout)
            except Exception as exc:  # noqa: BLE001
                return r.error(f"设备调用失败: {exc}")
            out = sh.output
            self._save(f"dump_{i}.log", out)
            try:
                d = parse_dump(out, source=f"dump_{i}.log")
            except DumpError as e:
                hint = ("设备上的 host 不含 e21dump stage，请加 --deploy 重新部署"
                        if "[E21DUMP" not in out else "stage 报错")
                return r.error(f"text[{i}] dump 失败（{hint}; rc={sh.returncode}）: {e}")
            if d["truth"] is None:
                return r.error(f"text[{i}] dump 缺少 truth 行，无法比对")
            d["requested"] = text
            d["duration_ms"] = int((time.time() - started) * 1000)
            cases.append(d)
            self.logger.info("真机 dump 完成", cid=d["dump_cid"], truth=d["truth"])
        r.data.update(cases=cases, source="device")
        return r

    def stage_decode(self, cases: List[Dict]) -> ExecutionResult:
        r = ExecutionResult("decode")
        out = []
        for d in cases:
            dec = decode_string(d["slots"])
            checks = {
                "cid_supported": dec.get("cid") in (94, 95),
                "cid_matches_dump": dec.get("cid") == d["dump_cid"],
                "length_sane": 0 <= dec.get("length", -1) <= 4096,
                "value_matches_truth": bool(dec.get("ok")) and dec.get("value")
                == normalize_truth(d["truth"], dec["cid"]),
                "tagged_is_untagged_plus_1": int(d["tagged"], 16) == int(d["untagged"], 16) + 1,
            }
            ok = bool(dec.get("ok")) and all(checks.values())
            out.append(dict(source=d["source"], truth=d["truth"], decoded=dec,
                            checks=checks, ok=ok))
        r.data["cases"] = out
        r.add_evidence(f"E21:{self.profile.profile_id}")
        failed = [c["source"] for c in out if not c["ok"]]
        if failed:
            r.error("离线 decode 比对失败: %s" % failed)
        return r

    def stage_replay(self, cases: List[Dict], libapp: Path) -> ExecutionResult:
        r = ExecutionResult("replay")
        try:
            info = self.check_libapp(libapp)
            rep = Replayer(Path(libapp).read_bytes(), log=self.logger.info)
            getter = rep.select_getter()
            out = []
            for i, d in enumerate(cases):
                res = rep.replay(d["slots"], i, d["truth"])
                res["source"] = d["source"]
                res["truth"] = d["truth"]
                out.append(res)
        except (ReplayError, ValueError, OSError) as exc:
            return r.error(f"Unicorn 重放失败: {exc}")
        r.data.update(libapp=info, pp_getter=getter, cases=out)
        r.add_evidence(f"E22:{self.profile.profile_id}")
        failed = [c["source"] for c in out if not c["ok"]]
        if failed:
            r.error("Unicorn 重放比对失败: %s" % failed)
        return r

    # -- orchestration -------------------------------------------------
    def run(self, texts: Optional[List[str]] = None, from_dumps: Optional[List[str]] = None,
            libapp: Optional[str] = None, deploy_fn: Optional[Callable[[], Dict]] = None,
            remote_dir: str = "") -> Dict:
        texts = list(texts or DEFAULT_PROBES)
        dumps = [Path(p) for p in (from_dumps or [])]
        steps: Dict[str, ExecutionResult] = {}

        t = time.time()
        steps["deploy"] = self.stage_deploy(deploy_fn)
        blocker = "deploy" if not steps["deploy"].ok else ""
        if blocker:
            steps["dump"] = self._skipped("dump", blocker)
        else:
            steps["dump"] = self.stage_dump(texts, dumps, remote_dir)
            if steps["dump"].ok:
                self.logger.info("真机 dump 完成", count=len(steps["dump"].data["cases"]))
        blocker = blocker or ("dump" if not steps["dump"].ok else "")
        cases = steps["dump"].data.get("cases", []) if not blocker else []

        if blocker:
            steps["decode"] = self._skipped("decode", blocker)
        else:
            steps["decode"] = self.stage_decode(cases)
        blocker = blocker or ("decode" if not steps["decode"].ok else "")

        if blocker:
            steps["replay"] = self._skipped("replay", blocker)
        elif not libapp:
            steps["replay"] = self._skipped("replay", "未提供 libapp.so（--libapp 或 --work-dir）")
            blocker = "replay"
        else:
            steps["replay"] = self.stage_replay(cases, Path(libapp))
            if not steps["replay"].ok:
                blocker = "replay"

        passed = all(s.ok for s in steps.values())
        report = {
            "profile": self.profile.profile_id,
            "dart_vm": self.profile.data.get("runtime", {}).get("dart_vm"),
            "passed": passed,
            "steps": {k: v.to_dict() for k, v in steps.items()},
            "total": len(cases),
            "limits": LIMITS,
            "duration_ms": int((time.time() - t) * 1000),
        }
        self._save("sandbox_report.json", json.dumps(report, ensure_ascii=False, indent=2))
        return report
