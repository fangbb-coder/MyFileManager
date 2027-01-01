"""批次 2(UI):CleanerTab._on_clean 的会话装配路径(不启动 mainloop)。

用 `object.__new__(CleanerTab)` + 假 messagebox / 假线程,验证:
  1. GUI 与 CLI 用同一份 prepare_clean_session 结果:C cleaner 拿到会话白名单、
     会话策略与筛选后的 id;
  2. 高级项在逐项确认被取消时,绝不构造 Cleaner(不产生任何删除)。

运行: python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import cleaner
from engine import targets as engine_targets
from engine import winapi as engine_winapi
from ui.pages import junk_files as junk_page


class _FakeVar:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value


class _FakeMessageBox:
    def __init__(self, summary=True):
        self.summary = summary
        self.warnings = []

    def askyesno(self, *_a, **_kw):
        return self.summary

    def showwarning(self, title, message):
        self.warnings.append((title, message))

    def showerror(self, *_a, **_kw):
        return "ok"

    def showinfo(self, *_a, **_kw):
        return "ok"


class _NoopThread:
    def __init__(self, target=None, args=(), daemon=None, **_kw):
        self.target = target
        self.args = args

    def start(self):
        return None


def _make_tab(selected: dict, scan_results: dict):
    tab = object.__new__(cleaner.CleanerTab)
    tab.parent = mock.Mock()
    tab.log = lambda *_a, **_kw: None
    tab._selected_drive = lambda: "C"
    tab.set_status = lambda *_a, **_kw: None
    tab._set_drive_enabled = lambda *_a, **_kw: None
    tab.scan_btn = mock.Mock()
    tab.clean_btn = mock.Mock()
    tab.cancel_btn = mock.Mock()
    tab.busy = False
    tab.check_vars = {tid: _FakeVar(True) for tid in selected}
    tab.scan_results = scan_results
    tab.create_restore_var = _FakeVar(False)
    tab.empty_recycle_var = _FakeVar(False)
    return tab


class CleanSessionFlowTests(unittest.TestCase):
    def setUp(self):
        self.wl = {"extensions": [".env"], "path_prefixes": []}

    def test_gui_uses_session_whitelist_and_policy(self):
        tab = _make_tab({"user_temp": True}, {"user_temp": {"size": 123}})
        with mock.patch.object(junk_page, "messagebox", _FakeMessageBox()), \
             mock.patch.object(engine_targets, "load_whitelist", return_value=self.wl), \
             mock.patch.object(engine_winapi, "is_admin", return_value=False), \
             mock.patch.object(junk_page, "get_delete_mode", return_value="recycle"), \
             mock.patch.object(junk_page, "threading") as fake_threading, \
             mock.patch.object(junk_page, "Cleaner") as fake_cleaner:
            fake_threading.Thread = _NoopThread
            tab._on_clean()

        kwargs = fake_cleaner.call_args.kwargs
        self.assertIs(self.wl, kwargs["whitelist"], "GUI 必须用会话白名单构造 Cleaner")
        self.assertEqual("recycle", kwargs["policy"])
        self.assertTrue(tab.busy)

    def test_gui_advanced_cancel_never_constructs_cleaner(self):
        tab = _make_tab({"dism_resetbase": True}, {"dism_resetbase": {"size": 1}})
        tab._confirm_advanced_target = lambda _t: False     # 逐项确认时点取消
        with mock.patch.object(junk_page, "messagebox", _FakeMessageBox()), \
             mock.patch.object(engine_targets, "load_whitelist", return_value=self.wl), \
             mock.patch.object(engine_winapi, "is_admin", return_value=True), \
             mock.patch.object(engine_winapi, "create_restore_point", return_value=True), \
             mock.patch.object(junk_page, "threading") as fake_threading, \
             mock.patch.object(junk_page, "Cleaner") as fake_cleaner:
            fake_threading.Thread = _NoopThread
            tab._on_clean()

        fake_cleaner.assert_not_called()
        self.assertFalse(tab.busy)

    def test_gui_summary_cancel_never_constructs_cleaner(self):
        tab = _make_tab({"user_temp": True}, {"user_temp": {"size": 1}})
        with mock.patch.object(junk_page, "messagebox", _FakeMessageBox(summary=False)), \
             mock.patch.object(engine_targets, "load_whitelist", return_value=self.wl), \
             mock.patch.object(engine_winapi, "is_admin", return_value=False), \
             mock.patch.object(junk_page, "get_delete_mode", return_value="recycle"), \
             mock.patch.object(junk_page, "threading") as fake_threading, \
             mock.patch.object(junk_page, "Cleaner") as fake_cleaner:
            fake_threading.Thread = _NoopThread
            tab._on_clean()

        fake_cleaner.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
