"""离线自检：不依赖设备，验证骨架自身的配置、接口与证据一致性。"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.bridge import AgentBridge  # noqa: E402
from common.result import ExecutionResult  # noqa: E402
from runtime.profile import ApplicabilityError, ProfileLoader  # noqa: E402
from validation.semantic import EXPECTATIONS, SemanticValidator  # noqa: E402


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.loader = ProfileLoader(ROOT / "profiles")

    def test_profiles_load(self):
        ids = self.loader.list_profiles()
        self.assertIn("localsend-arm64", ids)
        for pid in ids:
            p = self.loader.load(pid)
            self.assertTrue(p.profile_id)
            self.assertTrue(p.precompiled)

    def test_offsets_have_applicability_and_evidence(self):
        for pid in self.loader.list_profiles():
            p = self.loader.load(pid)
            for name in p.data["offsets"]:
                tag = p.offset_applies_to(name)
                self.assertTrue(tag, f"{name} 缺 applies_to")
                self.assertTrue(p.data["offsets"][name].get("evidence"),
                                f"{name} 缺 evidence")

    def test_require_applicability_rejects_foreign_binary(self):
        p = self.loader.load("localsend-arm64")
        with self.assertRaises(ApplicabilityError):
            p.require_applicability("flag_interpret_irregexp", "libflutter.so@3.10@OtherApp")
        val = p.require_applicability("flag_interpret_irregexp", "libflutter.so@3.11.5@LocalSend-v1.19.0-arm64")
        self.assertEqual(val, 0xaf5170)

    def test_capability_registry_matches_profile(self):
        reg = json.loads((ROOT / "config" / "capability_registry.json").read_text(encoding="utf-8"))
        self.assertEqual(reg["schema_version"], "1.0")
        p = self.loader.load("localsend-arm64")
        self.assertEqual(set(reg["capabilities"]), set(p.data["capabilities"]))
        for name, entry in reg["capabilities"].items():
            self.assertIn(entry["status"], ("verified", "limited", "unsupported", "untested"))
            self.assertTrue(entry["reason"], f"{name} 缺原因")
            self.assertTrue(entry["evidence"], f"{name} 缺证据")

    def test_schemas_exist(self):
        for s in ("runtime_profile.schema.json", "capability_registry.schema.json"):
            path = ROOT / "config" / "schema" / s
            self.assertTrue(path.exists(), f"缺 schema: {s}")
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["$schema"], "http://json-schema.org/draft-07/schema#")


class InterfaceTests(unittest.TestCase):
    def test_parse_e13_fields_real_format(self):
        sample = (
            '[E13] +0x14 text     ptr=0x018808b9 cid=94\n'
            '[E13] text="add dark mode" (len=13, cid=94)\n'
            '[E13] breaking=0 (bool cid=63 ptr=0x000080b1 value_byte=0)\n'
            '[E13] category cid=10325 slots: +0x00=0x02855236 +0x04=0x00000000 '
            '+0x08=0x00000000 +0x0c=0x00000000\n'
            '[E13] scopes cid=92 len=2\n'
            '[E13]   scopes[0] ptr=0x123 str="android"\n'
            '[E13]   scopes[1] ptr=0x456 str="ios"\n'
        )
        f = AgentBridge.parse_e13_fields(sample)
        self.assertEqual(f["text"], "add dark mode")
        self.assertEqual(f["breaking"], 0)
        self.assertEqual(f["category"], 0)
        self.assertEqual(f["scopes_items"], ["android", "ios"])

    def test_category_raw_int_not_smi(self):
        """category index 是 int32 原始值，必须从 slots 行读，不能用 SmI 行。"""
        sample = (
            '[E13] category cid=10325 slots: +0x00=0x02855236 +0x04=0x00000000 '
            '+0x08=0x00000004 +0x0c=0x00000000\n'
            '[E13]   category +0x08 SmI=2\n'  # agent 对偶数值打印 value>>1，是陷阱
        )
        self.assertEqual(AgentBridge.parse_e13_fields(sample)["category"], 4)
        odd = sample.replace("0x00000004", "0x00000001")
        self.assertEqual(AgentBridge.parse_e13_fields(odd)["category"], 1)

    def test_parse_e10sig_real_line(self):
        from discovery.scanner import _SIG_LINE
        line = ("[E10.1]   _parseEntry@1076387549               0    1    2    "
                "0    0    1    2    90    0    package:localsend_app/util/changelog.dart")
        m = _SIG_LINE.search(line)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "_parseEntry")
        self.assertEqual(int(m.group(8)), 1)     # VALUE
        self.assertEqual(int(m.group(12 - 1)), 0)  # prag

    def test_parse_found_signature(self):
        self.assertEqual(
            AgentBridge.parse_found_signature("x\nFound: _parseEntry(String) => ChangelogEntry\ny"),
            "_parseEntry(String) => ChangelogEntry",
        )

    def test_execution_result_contract(self):
        r = ExecutionResult("t")
        self.assertTrue(r.ok)
        r.error("bad")
        self.assertEqual(r.status, "failed")
        self.assertFalse(r.ok)
        d = r.to_dict()
        for key in ("stage", "status", "data", "evidence", "errors", "duration_ms"):
            self.assertIn(key, d)

    def test_semantic_expectations_from_source(self):
        v = SemanticValidator()
        self.assertEqual(len(EXPECTATIONS), 9)
        r = v.validate("i18n: translate", {
            "category": 0, "scopes_items": ["i18n"], "breaking": 0, "text": "translate",
        })
        self.assertTrue(r.ok, r.errors)
        bad = v.validate("i18n: translate", {
            "category": 4, "scopes_items": [], "breaking": 0, "text": "i18n: translate",
        })
        self.assertFalse(bad.ok)
        self.assertGreaterEqual(len(bad.data["mismatches"]), 3)

    def test_unregistered_expectation_is_skipped(self):
        r = SemanticValidator().validate("not in source", {"category": 0})
        self.assertEqual(r.status, "skipped")


class PipelineFailureTests(unittest.TestCase):
    """E14.1 V14：7 阶段失败语义离线验证（不依赖设备）。"""

    def setUp(self):
        from execution.pipeline import ExecutionPipeline, STAGES
        self.STAGES = STAGES

        class FakeProfile:
            profile_id = "test-profile"
            data = {"agent": {"stages": {"e9invoke": "真实 Closure 间接调用"}}}

            def capability(self, name):
                return "limited" if name == "regexp_interpret_config" else "untested"

        self.pipe = ExecutionPipeline(FakeProfile(), None, None)

    def test_stages_are_seven(self):
        self.assertEqual(len(self.STAGES), 7)
        self.assertEqual(self.STAGES[0], "environment")
        self.assertEqual(self.STAGES[-1], "validate")

    def test_report_passed_true_only_when_all_seven_ok(self):
        steps = {s: ExecutionResult(s) for s in self.STAGES}
        self.assertTrue(self.pipe.report(dict(steps))["passed"])
        steps["discover"] = ExecutionResult.failure("discover", "无匹配")
        report = self.pipe.report(steps)
        self.assertEqual(len(report["steps"]), 7)
        self.assertFalse(report["passed"])
        self.assertEqual(report["steps"]["discover"]["status"], "failed")

    def test_report_fills_missing_stage_as_skipped(self):
        steps = {"environment": ExecutionResult("environment")}
        report = self.pipe.report(steps)
        self.assertEqual(len(report["steps"]), 7)
        self.assertEqual(report["steps"]["validate"]["status"], "skipped")
        self.assertFalse(report["passed"])

    def test_skipped_carries_blocker_reason(self):
        failed = ExecutionResult.failure("discover", "无匹配候选")
        s = self.pipe._skipped("signature", failed)
        self.assertEqual(s.status, "skipped")
        self.assertIn("discover", s.data["reason"])
        self.assertIn("无匹配候选", s.data["reason"])

    def test_capability_blocks_named_arguments(self):
        sig = {"name": "_remainingTimeLong", "named": 1,
               "conditions": {"positional_arguments": "blocked"}}
        r = self.pipe.stage_capability(sig, want_regexp_flag=False)
        self.assertFalse(r.ok)
        self.assertFalse(r.data["callable"])
        self.assertTrue(any("命名参数" in e for e in r.errors))
        self.assertIn("registry:named_arguments=unsupported", r.evidence)

    def test_capability_allows_positional_with_limited_flag(self):
        sig = {"name": "_parseEntry", "named": 0,
               "conditions": {"positional_arguments": "ok"}}
        r = self.pipe.stage_capability(sig, want_regexp_flag=True)
        self.assertTrue(r.ok, r.errors)
        self.assertTrue(r.data["callable"])

    def test_capability_blocks_flag_when_profile_unauthorized(self):
        class NoFlagProfile:
            profile_id = "test"
            data = {"agent": {"stages": {"e9invoke": "x"}}}

            def capability(self, name):
                return "untested"

        self.pipe.profile = NoFlagProfile()
        sig = {"name": "_parseEntry", "named": 0,
               "conditions": {"positional_arguments": "ok"}}
        r = self.pipe.stage_capability(sig, want_regexp_flag=True)
        self.assertFalse(r.ok)
        self.assertTrue(any("profile 声明" in e for e in r.errors))


class ErrorTaxonomyAndReportTests(unittest.TestCase):
    """E14.2/E14.3：错误分类与证据报告的离线自检。"""

    def test_error_classification_known_and_unknown(self):
        from validation.error_taxonomy import classify
        known = classify("NAMED_ARGUMENTS_UNSUPPORTED", "含 1 命名参数")
        self.assertEqual(known.category, "capability")
        self.assertEqual(known.severity, "blocked")
        self.assertIn("P1", known.remediation)
        unknown = classify("SOMETHING_NEW", "x")
        self.assertEqual(unknown.category, "unclassified")
        self.assertIn("人工分析", unknown.remediation)

    def test_capability_emits_classified_blockers(self):
        from execution.pipeline import ExecutionPipeline

        class P:
            profile_id = "t"
            data = {"agent": {"stages": {"e9invoke": "x"}}}

            def capability(self, name):
                return "limited"

        pipe = ExecutionPipeline(P(), None, None)
        r = pipe.stage_capability({"name": "f", "named": 2,
                                   "conditions": {"positional_arguments": "blocked"}}, False)
        cb = r.data["classified_blockers"]
        self.assertEqual(len(cb), 1)
        self.assertEqual(cb[0]["code"], "NAMED_ARGUMENTS_UNSUPPORTED")
        self.assertTrue(cb[0]["remediation"])

    def test_evidence_report_markdown(self):
        from validation.evidence_report import render_markdown
        report = {
            "profile": "p", "passed": False, "evidence": ["E13"],
            "steps": {
                s: {"stage": s, "status": "skipped", "data": {}, "errors": [],
                    "evidence": [], "duration_ms": 0}
                for s in ("environment", "discover", "signature", "capability",
                          "execute", "decode", "validate")
            },
        }
        report["steps"]["capability"] = {
            "stage": "capability", "status": "failed",
            "data": {"callable": False, "classified_blockers": [
                {"code": "NAMED_ARGUMENTS_UNSUPPORTED", "severity": "blocked",
                 "category": "capability", "detail": "x", "remediation": "P1 未解决"}]},
            "errors": ["命名参数"], "evidence": [], "duration_ms": 0,
        }
        md = render_markdown(report)
        self.assertIn("passed: **False**", md)
        self.assertIn("NAMED_ARGUMENTS_UNSUPPORTED", md)
        self.assertIn("01 Environment Detection", md)
        self.assertIn("07 Validation", md)


class BaselineTests(unittest.TestCase):
    def test_agent_source_untouched(self):
        """工程骨架不得以任何方式替换实验基线源码。"""
        agent_c = ROOT.parent / "host" / "faee_host" / "faee_host.c"
        self.assertTrue(agent_c.exists(), "实验基线 faee_host.c 不存在")
        self.assertGreater(agent_c.stat().st_size, 100_000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
