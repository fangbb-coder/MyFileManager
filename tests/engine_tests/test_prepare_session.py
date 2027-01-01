"""批次 2(P1):统一会话准备 prepare_clean_session 的分支覆盖。

覆盖 fix-plan「批次 2 / 2.1、2.2」与 fix-standard §3:
  1. 白名单必加载:Cleaner 缺 whitelist 抛异常;会话只读一次并原样交给 Cleaner;
  2. advanced 门禁:默认拒绝,需 --allow-advanced 或 GUI 逐项强确认;
  3. 还原点:管理员 + advanced + 创建失败 → 中止;dry-run 不创建;
  4. 目标级筛选:非系统盘 command 项、保守模式、非管理员系统级高级项;
  5. run_cli 选项 1 不再一键清全部项(不含 dism_resetbase 等);
  6. CLI --dry-run 不删除、--policy 校验与 purge 确认。

运行: python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import cleaner
from engine import cli as engine_cli
from engine import targets as engine_targets
from engine import winapi as engine_winapi

ADVANCED_COMMANDS = ("hibernation_disable", "vss_shadow_cleanup",
                     "dism_component_cleanup", "dism_resetbase",
                     "cleanmgr_sagerun")


def _capture():
    """把 stdout 收集起来,用于断言 CLI 的 JSON/文本输出。"""
    buf = io.StringIO()
    return buf, contextlib.redirect_stdout(buf)


class _FakeScanner:
    """扫描替身:不碰真实磁盘,只为 CLI 路径提供 results。"""

    def __init__(self, *args, **kwargs):
        self.results = {}

    def scan_all(self, target_ids=None):
        ids = list(target_ids or [])
        self.results = {
            tid: {"size": 10, "files": 1, "paths": [], "exists": True, "kind": "files"}
            for tid in ids
        }
        return self.results


# ====================== 1. 白名单必加载 ======================

class WhitelistRequiredTests(unittest.TestCase):
    def test_cleaner_without_whitelist_raises(self):
        """标准 §3.2.1:Cleaner 缺 whitelist 必须抛异常,不能静默变成零保护。"""
        with self.assertRaises(ValueError):
            cleaner.Cleaner(log_callback=lambda *a, **k: None)

    def test_cleaner_with_whitelist_ok(self):
        engine = cleaner.Cleaner(log_callback=lambda *a, **k: None, whitelist={})
        self.assertEqual({}, engine.whitelist)

    def test_session_loads_whitelist_once_and_passes_it_on(self):
        wl = {"extensions": [".env"], "path_prefixes": []}
        with mock.patch.object(engine_targets, "load_whitelist", return_value=wl) as loader:
            session = cleaner.prepare_clean_session(["user_temp"])
        self.assertTrue(session.ok, session.message)
        self.assertEqual(1, loader.call_count, "白名单只允许读一次")
        self.assertIs(wl, session.whitelist)

    def test_empty_whitelist_is_logged(self):
        """>白名单为空时也要留痕(标准 §3.2.1)。"""
        logs = []
        with mock.patch.object(engine_targets, "load_whitelist",
                               return_value={"extensions": [], "path_prefixes": []}):
            session = cleaner.prepare_clean_session(["user_temp"], log=logs.append)
        self.assertTrue(session.ok, session.message)
        self.assertTrue(any("白名单" in line for line in logs), logs)


# ====================== 2. advanced 门禁 ======================

class AdvancedGateTests(unittest.TestCase):
    def setUp(self):
        wl = {"extensions": [], "path_prefixes": []}
        patcher = mock.patch.object(engine_targets, "load_whitelist", return_value=wl)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_advanced_refused_without_flag(self):
        # 管理员场景:高级项不会被权限筛选剔除,才能走到门禁
        with mock.patch.object(engine_winapi, "is_admin", return_value=True), \
             mock.patch.object(engine_winapi, "create_restore_point", return_value=True):
            session = cleaner.prepare_clean_session(["dism_resetbase"])
        self.assertFalse(session.ok)
        self.assertIn("--allow-advanced", session.message)
        self.assertFalse(session.needs_restore_point)

    def test_advanced_allowed_with_flag(self):
        with mock.patch.object(engine_winapi, "is_admin", return_value=True), \
             mock.patch.object(engine_winapi, "create_restore_point", return_value=True):
            session = cleaner.prepare_clean_session(
                ["dism_resetbase"], allow_advanced=True)
        self.assertTrue(session.ok, session.message)
        self.assertTrue(session.needs_restore_point)
        self.assertTrue(session.restore_point_ok)
        self.assertIn("dism_resetbase", session.ids)

    def test_advanced_allowed_by_gui_confirm_callback(self):
        confirm = mock.Mock(return_value=True)
        with mock.patch.object(engine_winapi, "is_admin", return_value=True), \
             mock.patch.object(engine_winapi, "create_restore_point", return_value=True):
            session = cleaner.prepare_clean_session(
                ["dism_resetbase"], allow_advanced=False,
                confirm_advanced=confirm)
        self.assertTrue(session.ok, session.message)
        confirm.assert_called_once()
        self.assertEqual(["dism_resetbase"], [t["id"] for t in confirm.call_args[0][0]])

    def test_advanced_cancelled_by_gui_confirm_callback(self):
        with mock.patch.object(engine_winapi, "is_admin", return_value=True), \
             mock.patch.object(engine_winapi, "create_restore_point", return_value=True):
            session = cleaner.prepare_clean_session(
                ["dism_resetbase"], confirm_advanced=lambda _adv: False)
        self.assertFalse(session.ok)
        self.assertIn("取消", session.message)

    def test_non_admin_advanced_commands_are_dropped(self):
        with mock.patch.object(engine_winapi, "is_admin", return_value=False), \
             mock.patch.object(engine_winapi, "create_restore_point", return_value=False):
            session = cleaner.prepare_clean_session(None, level="advanced",
                                                    allow_advanced=True)
        self.assertTrue(session.ok, session.message)
        dropped = {s["id"] for s in session.skipped}
        self.assertTrue(set(ADVANCED_COMMANDS) <= dropped, dropped)
        self.assertFalse(set(ADVANCED_COMMANDS) & set(session.ids))
        self.assertTrue(any(s["reason"].startswith("需要管理员权限")
                            for s in session.skipped))

    def test_conservative_mode_drops_advanced(self):
        with mock.patch.object(engine_targets, "profile_conservative", return_value=True):
            session = cleaner.prepare_clean_session(
                ["user_temp", "windows_old"], allow_advanced=True)
        self.assertTrue(session.ok, session.message)
        self.assertEqual(["user_temp"], session.ids)
        self.assertTrue(any(s["reason"].startswith("保守模式")
                            for s in session.skipped))


# ====================== 3. 还原点 ======================

class RestorePointTests(unittest.TestCase):
    def setUp(self):
        wl = {"extensions": [], "path_prefixes": []}
        patcher = mock.patch.object(engine_targets, "load_whitelist", return_value=wl)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_admin_advanced_restore_failure_aborts(self):
        with mock.patch.object(engine_winapi, "is_admin", return_value=True), \
             mock.patch.object(engine_winapi, "create_restore_point", return_value=False):
            session = cleaner.prepare_clean_session(
                ["dism_resetbase"], allow_advanced=True)
        self.assertFalse(session.ok)
        self.assertIn("还原点", session.message)
        self.assertFalse(session.restore_point_ok)

    def test_restore_point_created_once(self):
        with mock.patch.object(engine_winapi, "is_admin", return_value=True), \
             mock.patch.object(engine_winapi, "create_restore_point",
                               return_value=True) as creator:
            session = cleaner.prepare_clean_session(
                ["dism_resetbase"], allow_advanced=True)
        self.assertTrue(session.ok, session.message)
        creator.assert_called_once()

    def test_dry_run_skips_restore_point(self):
        with mock.patch.object(engine_winapi, "is_admin", return_value=True), \
             mock.patch.object(engine_winapi, "create_restore_point",
                               return_value=True) as creator:
            session = cleaner.prepare_clean_session(
                ["dism_resetbase"], allow_advanced=True, dry_run=True)
        self.assertTrue(session.ok, session.message)
        self.assertTrue(session.needs_restore_point)
        creator.assert_not_called()

    def test_no_advanced_no_restore_point(self):
        with mock.patch.object(engine_winapi, "create_restore_point",
                               return_value=True) as creator:
            session = cleaner.prepare_clean_session(["user_temp"])
        self.assertTrue(session.ok, session.message)
        self.assertFalse(session.needs_restore_point)
        creator.assert_not_called()


# ====================== 4. 目标级筛选与策略 ======================

class FilterAndPolicyTests(unittest.TestCase):
    def setUp(self):
        wl = {"extensions": [], "path_prefixes": []}
        patcher = mock.patch.object(engine_targets, "load_whitelist", return_value=wl)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_non_system_drive_drops_command_targets(self):
        other = "D" if cleaner._SYSTEM_DRIVE != "D" else "E"
        session = cleaner.prepare_clean_session(
            ["dism_resetbase", "user_temp"], drive=other)
        self.assertTrue(session.ok, session.message)
        self.assertEqual(["user_temp"], session.ids)
        reasons = [s["reason"] for s in session.skipped]
        self.assertTrue(any(r.startswith("系统级操作仅对") for r in reasons), reasons)

    def test_policy_is_resolved(self):
        session = cleaner.prepare_clean_session(
            ["user_temp"], policy=cleaner.DeletePolicy.PURGE)
        self.assertEqual("purge", session.policy)
        session = cleaner.prepare_clean_session(["user_temp"])
        self.assertEqual("recycle", session.policy)

    def test_unknown_level_reports_error(self):
        session = cleaner.prepare_clean_session(None, level="不存在的档位")
        self.assertFalse(session.ok)
        self.assertIn("未知档位", session.message)

    def test_unknown_ids_report_empty(self):
        session = cleaner.prepare_clean_session(["no_such_target"])
        self.assertFalse(session.ok)
        self.assertIn("没有匹配到", session.message)

    def test_ui_confirm_cancel_stops_session(self):
        seen = {}

        def _confirm(session):
            seen["targets"] = [t["id"] for t in session.targets]
            return False

        session = cleaner.prepare_clean_session(
            ["user_temp"], ui_confirm=_confirm)
        self.assertFalse(session.ok)
        self.assertEqual("用户取消", session.message)
        self.assertEqual(["user_temp"], seen["targets"])


# ====================== 5. run_cli 选项 1 ======================

class RunCliOptionOneTests(unittest.TestCase):
    def test_option_one_excludes_advanced(self):
        """标准 §3.2.6:交互式「选项 1」不得一键清全部(含不可逆高级项)。"""
        cleaned = {}

        class _FakeCleaner:
            def __init__(self, *a, **kw):
                cleaned["whitelist"] = kw.get("whitelist")

            def clean_all(self, ids):
                cleaned["ids"] = list(ids)
                return {"removed": 0, "freed": 0, "errors": 0, "skipped": 0}

        answers = iter(["1", "n", "y"])
        with mock.patch.object(engine_cli, "_safe_input",
                               side_effect=lambda *a, **kw: next(answers)), \
             mock.patch.object(engine_cli, "Scanner", _FakeScanner), \
             mock.patch.object(engine_cli, "Cleaner", _FakeCleaner), \
             contextlib.redirect_stdout(io.StringIO()):
            cleaner.run_cli()

        ids = set(cleaned.get("ids") or [])
        self.assertTrue(ids, "选项 1 必须真的执行清理")
        self.assertFalse(set(ADVANCED_COMMANDS) & ids, ids)
        self.assertIn("user_temp", ids)
        self.assertIsNotNone(cleaned.get("whitelist"),
                             "Cleaner 必须拿到会话级白名单")


# ====================== 6. CLI 参数 ======================

class CliFlagTests(unittest.TestCase):
    def setUp(self):
        self.wl = {"extensions": [".env"], "path_prefixes": []}
        patcher = mock.patch.object(engine_targets, "load_whitelist", return_value=self.wl)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tmp = Path(tempfile.mkdtemp(prefix="cli_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fake_id = "zz_dry_run_fixture"
        self.fake = {"id": self.fake_id, "name": "演练夹具", "paths": [str(self.tmp)],
                     "level": "safe", "desc": "仅测试用"}
        cleaner.CLEAN_TARGETS.append(self.fake)
        self.addCleanup(cleaner.CLEAN_TARGETS.remove, self.fake)

    def test_advanced_clean_refused_exit_code(self):
        buf, redirect = _capture()
        with redirect:
            rc = cleaner._run_headless_inner(
                ["--clean", "--level", "advanced", "--yes"], True)
        self.assertEqual(2, rc)
        payload = json.loads(buf.getvalue())
        self.assertIn("--allow-advanced", payload["error"])

    def test_invalid_policy_exit_code(self):
        buf, redirect = _capture()
        with redirect:
            rc = cleaner._run_headless_inner(["--scan", "--policy", "bogus"], True)
        self.assertEqual(2, rc)
        self.assertIn("--policy", buf.getvalue())

    def test_purge_requires_confirmation_without_yes(self):
        victim = self.tmp / "keep.bin"
        victim.write_bytes(b"x" * 32)
        asked = {"n": 0}

        def _answer(*_a, **_kw):
            asked["n"] += 1
            return "n"

        with mock.patch.object(engine_cli, "_safe_input", side_effect=_answer), \
             contextlib.redirect_stdout(io.StringIO()):
            rc = cleaner._run_headless_inner(
                ["--clean", "--ids", self.fake_id, "--policy", "purge"], False)
        self.assertEqual(0, rc)
        self.assertEqual(1, asked["n"], "无 --yes 时必须交互确认")
        self.assertTrue(victim.exists(), "用户拒绝后不得删除")

    def test_dry_run_json_lists_would_delete_without_deleting(self):
        victim = self.tmp / "keep.bin"
        victim.write_bytes(b"x" * 1024)
        mtime_before = victim.stat().st_mtime_ns
        buf, redirect = _capture()
        with mock.patch.object(engine_cli, "Cleaner",
                               side_effect=AssertionError("dry-run 不应执行删除")), \
             redirect:
            rc = cleaner._run_headless_inner(
                ["--clean", "--ids", self.fake_id, "--dry-run", "--json"], True)
        self.assertEqual(0, rc)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["dry_run"])
        self.assertEqual(1024, payload["would_delete_bytes"])
        entry = payload["would_delete"][0]
        self.assertEqual(self.fake_id, entry["id"])
        self.assertEqual("delete", entry["action"])
        self.assertIn(str(self.tmp), entry["paths"][0])
        self.assertTrue(victim.exists(), "dry-run 不得删除任何文件")
        self.assertEqual(mtime_before, victim.stat().st_mtime_ns,
                         "dry-run 不得改动文件 mtime")

    def test_whitelist_is_honoured_by_cli(self):
        keep = self.tmp / "keep.env"
        gone = self.tmp / "drop.bin"
        keep.write_bytes(b"x" * 8)
        gone.write_bytes(b"x" * 8)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cleaner._run_headless_inner(
                ["--clean", "--ids", self.fake_id, "--yes"], False)
        self.assertEqual(0, rc)
        self.assertTrue(keep.exists(), "白名单 .env 必须保留")
        self.assertFalse(gone.exists(), "非白名单文件应被清理")
        self.assertIn("跳过", out.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
