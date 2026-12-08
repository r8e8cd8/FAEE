"""Sandbox 离线自检：dump 解析 / decode / stage 注入 / PP getter 定位与 Unicorn 重放。

- 不依赖设备的用例随时可跑（fixtures 是 E21 真机 dump 的原始日志）。
- 需要 unicorn 或本地 libapp.so 的用例在条件不满足时显式 skip，不伪装通过。
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sandbox.decode import (DumpError, decode_string, normalize_truth,  # noqa: E402
                            parse_dump, to_stage_arg)

FIXTURES = ROOT / "tests" / "fixtures" / "sandbox"
# 本地 libapp.so 候选位置（.so 不入库；存在时才跑真实机器码重放）
LIBAPP_CANDIDATES = (
    ROOT.parent / "analysis" / "autobuild" / "binaries" / "lib" / "arm64-v8a" / "libapp.so",
    ROOT.parent / "analysis" / "billd" / "lib" / "arm64-v8a" / "libapp.so",
)


def _fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8", errors="replace")


def _find_libapp():
    for p in LIBAPP_CANDIDATES:
        if p.exists():
            return p
    return None


class DumpDecodeTests(unittest.TestCase):
    def test_parse_recorded_device_dump(self):
        d = parse_dump(_fixture("e21_dump.log"), "e21_dump.log")
        self.assertEqual(d["dump_cid"], 94)
        self.assertEqual(d["truth"], "FAEE-E21-object")
        self.assertEqual(len(d["slots"]), 16)
        self.assertEqual(d["slots"][0], 0x0005E25C)

    def test_decode_one_byte_matches_truth(self):
        d = parse_dump(_fixture("e21_dump.log"))
        dec = decode_string(d["slots"])
        self.assertTrue(dec["ok"], dec)
        self.assertEqual(dec["cid"], 94)
        self.assertEqual(dec["length"], 15)
        self.assertEqual(dec["value"], "FAEE-E21-object")

    def test_decode_two_byte_utf16_matches_truth(self):
        d = parse_dump(_fixture("e21_dump3.log"))
        dec = decode_string(d["slots"])
        self.assertTrue(dec["ok"], dec)
        self.assertEqual(dec["cid"], 95)
        # Dart length 是 code unit 数，与 Dart_StringToCString 的 UTF-8 字节数不同
        self.assertEqual(dec["length"], 13)
        self.assertEqual(dec["value"], "中文-unicode-42")
        self.assertEqual(normalize_truth(d["truth"], 95), dec["value"])

    def test_all_three_recorded_cases_pass_e21_checks(self):
        for name in ("e21_dump.log", "e21_dump2.log", "e21_dump3.log"):
            d = parse_dump(_fixture(name))
            dec = decode_string(d["slots"])
            self.assertTrue(dec["ok"], name)
            self.assertEqual(dec["cid"], d["dump_cid"], name)
            self.assertEqual(dec["value"], normalize_truth(d["truth"], dec["cid"]), name)
            self.assertEqual(int(d["tagged"], 16), int(d["untagged"], 16) + 1, name)

    def test_rejects_log_without_dump_header(self):
        with self.assertRaises(DumpError):
            parse_dump("[FAEE] stage=e3\n完成")
        with self.assertRaises(DumpError):
            parse_dump("[E21DUMP-FAIL] Dart_StringToCString: boom")

    def test_rejects_truncated_slots(self):
        import re
        # 旧格式（E21 记录）无 nslots 行，不做行数校验；新格式声明了 nslots 就必须对得上
        pat = re.compile(r"\[E21DUMP\] slot\[11\]=0x[0-9a-f]+\r?\n")
        text = pat.sub("", _fixture("e21_dump3.log"))
        self.assertNotIn("slot[11]", text)
        parse_dump(text)
        with self.assertRaises(DumpError):
            parse_dump(text.replace(
                "[E21DUMP] truth=", "[E21DUMP] nslots=15\n[E21DUMP] truth="))

    def test_decode_rejects_unsupported_cid_and_missing_data(self):
        bad = decode_string({0: (1 << 12), 2: 4})
        self.assertFalse(bad["ok"])
        self.assertIn("unsupported cid", bad["error"])
        miss = decode_string({0: (94 << 12) | 1, 2: 30})
        self.assertFalse(miss["ok"])

    def test_to_stage_arg_keeps_ascii_readable_and_hexes_the_rest(self):
        self.assertEqual(to_stage_arg("FAEE-probe-42"), "FAEE-probe-42")
        self.assertEqual(to_stage_arg('say "hi"\\'), "hex:" + 'say "hi"\\'.encode().hex())
        hexed = to_stage_arg("中文-unicode-42")
        self.assertTrue(hexed.startswith("hex:"))
        self.assertEqual(bytes.fromhex(hexed[4:]).decode("utf-8"), "中文-unicode-42")


class StageInjectionTests(unittest.TestCase):
    def setUp(self):
        from runtime import host_variant
        self.hv = host_variant
        self.source = (ROOT.parent / "host" / "faee_host" / "faee_host.c").read_text(encoding="utf-8")

    def test_baseline_has_no_sandbox_stage(self):
        self.assertNotIn('strcmp(stage, "e21dump")', self.source)

    def test_inject_adds_stage_before_anchor_exactly_once(self):
        out, injected = self.hv.inject_stages(self.source)
        self.assertEqual(injected, ["e21dump"])
        self.assertEqual(out.count('strcmp(stage, "e21dump")'), 1)
        self.assertLess(out.index('strcmp(stage, "e21dump")'), out.index(self.hv.INJECT_ANCHOR))
        # 注入是纯插入：删掉片段后应与基线逐字节一致
        start = out.index("    /* ---- FAEE-SANDBOX-DUMP")
        self.assertEqual(out[:start] + out[start + len(self.hv.STAGES_DIR.joinpath("sandbox_dump.c").read_text(encoding="utf-8")):],
                         self.source)

    def test_inject_refuses_duplicate_or_bad_anchor(self):
        out, _ = self.hv.inject_stages(self.source)
        with self.assertRaises(self.hv.VariantError):
            self.hv.inject_stages(out)
        with self.assertRaises(self.hv.VariantError):
            self.hv.inject_stages(self.source.replace(self.hv.INJECT_ANCHOR, ""))

    def test_snippet_uses_no_binary_specific_constants(self):
        snippet = self.hv.STAGES_DIR.joinpath("sandbox_dump.c").read_text(encoding="utf-8")
        import re
        m = re.search(r"static const uintptr_t NULL_SENTINEL\s*=\s*(0x[0-9a-fA-F]+)\s*;", snippet)
        self.assertIsNotNone(m, "片段必须用基线值声明 NULL_SENTINEL，才能被 host_variant 替换")
        self.assertEqual(int(m.group(1), 16), self.hv.BASELINE["null_sentinel"])
        self.assertNotIn("g_bias_flutter + 0x", snippet)

    def test_generate_after_inject_replaces_snippet_null_sentinel(self):
        """真机教训：注入必须在常量替换之前，否则片段带着基线偏移上真机 SEGV。

        断言用逐值检查而非字符串 NotIn——片段写 0x0aea1d0（前导零），
        NotIn("0xaea1d0") 会被骗过。"""
        import re
        from runtime.profile import ProfileLoader
        off, degraded = self.hv.build_offset_map(ProfileLoader(ROOT / "profiles").load("billd-arm64"))
        injected, _ = self.hv.inject_stages(self.source)
        out, _ = self.hv.generate(injected, off, "00" * 32, degraded=degraded)
        vals = [int(m.group(1), 16) for m in
                re.finditer(r"static const uintptr_t NULL_SENTINEL\s*=\s*(0x[0-9a-fA-F]+)", out)]
        self.assertTrue(vals)
        self.assertEqual(set(vals), {off["null_sentinel"]},
                         "所有 NULL_SENTINEL 声明都必须替换为 profile 值")


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from sandbox.replay import HAVE_UNICORN
        cls.libapp = _find_libapp()
        if not HAVE_UNICORN or cls.libapp is None:
            raise unittest.SkipTest("需要 unicorn 与本地 libapp.so（见 tests/test_sandbox.py LIBAPP_CANDIDATES）")
        from sandbox.replay import Replayer
        from sandbox.elf_loader import Elf64
        cls.data = cls.libapp.read_bytes()
        cls.elf = Elf64(cls.data)
        cls.rep = Replayer(cls.data)
        cls.getter = cls.rep.select_getter()

    def test_pp_getter_located_and_self_checked(self):
        self.assertEqual(self.getter["self_check"], "PASS")
        self.assertGreater(self.getter["candidates"], 0)
        from sandbox.replay import locate_pp_getters
        self.assertIn(int(self.getter["vaddr"], 16), [h[0] for h in locate_pp_getters(self.data, self.elf)])

    def test_recorded_dumps_replay_through_real_machine_code(self):
        for i, name in enumerate(("e21_dump.log", "e21_dump2.log", "e21_dump3.log")):
            d = parse_dump(_fixture(name), name)
            res = self.rep.replay(d["slots"], i, d["truth"])
            self.assertTrue(res["ok"], (name, res["checks"], res.get("error")))
            self.assertEqual(res["decoded"]["value"], normalize_truth(d["truth"], res["decoded"]["cid"]))

    def test_replay_detects_wrong_truth(self):
        d = parse_dump(_fixture("e21_dump.log"))
        res = self.rep.replay(d["slots"], 0, "not-the-same")
        self.assertFalse(res["ok"])
        self.assertFalse(res["checks"]["decoded_value_matches_truth"])


class PipelineFailureTests(unittest.TestCase):
    """四阶段失败语义：任一阶段失败即停，后续 skipped，passed 必为 False。"""

    class P:
        profile_id = "p"

        def __init__(self):
            self.data = {"runtime": {"dart_vm": "x"}}

        def binary_sha256(self, name):
            return "0" * 64

    def test_dump_failure_blocks_decode_and_replay(self):
        from sandbox.pipeline import SandboxPipeline
        class OfflineHost:
            def online(self):
                return False
        rep = SandboxPipeline(self.P(), OfflineHost()).run(["a"], [], None, remote_dir="/x")
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["steps"]["dump"]["status"], "failed")
        self.assertEqual(rep["steps"]["decode"]["status"], "skipped")
        self.assertIn("dump", rep["steps"]["decode"]["data"]["blocker"])
        self.assertEqual(rep["steps"]["replay"]["status"], "skipped")

    def test_libapp_mismatch_is_rejected(self):
        from sandbox.pipeline import SandboxPipeline
        libapp = _find_libapp()
        if libapp is None:
            self.skipTest("需要本地 libapp.so")
        pipe = SandboxPipeline(self.P(), None)
        with self.assertRaises(Exception) as ctx:
            pipe.check_libapp(libapp)
        self.assertIn("不匹配", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
