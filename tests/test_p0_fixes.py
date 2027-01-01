"""P0 批次回归测试(标准 unittest,可被 discover 收集)。

覆盖 fix-standard.md 的 P0-1 / P0-2 / P0-3:
  1. 唯一删除入口 delete_one / delete_many(默认回收站、PURGE 显式、
     盘符根/系统目录/保护名单拦截、whitelist 不能绕过、目录子项保护)
  2. 保护判定 fail-closed(%APPDATA% 展开、启动硬校验、异常→受保护、
     _NullProfile 保守模式、is_protected 可注入)
  3. 「同时清空回收站」不再死锁(Event 先建、等待超时、_clean_done 必执行)

运行:
  python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import os
import shutil
import subprocess  # noqa: F401  (仅测试,用于构造异常场景时占位)
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import contextlib

import cleaner
import machine_profile as mp

# 批次 4 engine 拆分:实现搬到 engine.targets / engine.fs_ops,
# 需要打桩的模块级名字(保护档案状态、删除策略状态)改在归属模块上打补丁。
# 断言一字未改,只跟随符号位置。
from engine import targets as engine_targets
from engine import winapi as engine_winapi
from ui.pages import junk_files as junk_page


# ====================== 公共工具 ======================

def _write(path: Path, size: int = 16) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    return path


class _FakeTrash:
    """回收站替身:记录路径,不真正移动(可模拟失败)。"""

    def __init__(self, ok: bool = True):
        self.ok = ok
        self.moved = []
        self.batches = []

    def one(self, path):
        if self.ok:
            self.moved.append(str(path))
        return self.ok

    def many(self, paths):
        paths = list(paths)
        self.batches.append(paths)
        if not self.ok:
            return 0, paths
        self.moved.extend(str(p) for p in paths)
        return len(paths), []


class _BaseTest(unittest.TestCase):
    def setUp(self):
        # 批次 4:会话内删除策略状态随实现搬到 engine.targets
        engine_targets._DELETE_MODE = engine_targets.DELETE_MODE_TRASH
        self.tmp = Path(tempfile.mkdtemp(prefix="p0_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(setattr, engine_targets, "_DELETE_MODE",
                        engine_targets.DELETE_MODE_TRASH)

    def trash_env(self, fake: _FakeTrash):
        """模拟 Windows:有回收站,并替换回收站 API(平台接口在 engine 层打桩)。"""
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(
            engine_targets, "trash_supported", mock.Mock(return_value=True)))
        stack.enter_context(mock.patch.object(
            engine_winapi, "move_to_recycle_bin", fake.one))
        stack.enter_context(mock.patch.object(
            engine_winapi, "move_to_recycle_bin_batch", fake.many))
        return stack


# ====================== 1. 唯一删除入口 ======================

class DeleteEntryTests(_BaseTest):
    def test_default_policy_is_recycle(self):
        f = _write(self.tmp / "cache" / "a.bin", 32)
        fake = _FakeTrash()
        with self.trash_env(fake):
            res = cleaner.delete_one(f)
        self.assertEqual("recycle", res.method)
        self.assertTrue(res.ok)
        self.assertEqual([str(f)], fake.moved)
        self.assertEqual(32, res.recycled)
        self.assertEqual(0, res.freed, "回收站模式不得把移入量当成「已释放」")
        self.assertTrue(f.exists(), "替身不真正移动,文件应还在")

    def test_purge_requires_explicit_policy(self):
        f = _write(self.tmp / "cache" / "b.bin", 64)
        fake = _FakeTrash()
        with self.trash_env(fake):
            res = cleaner.delete_one(f, policy=cleaner.DeletePolicy.PURGE)
        self.assertEqual("purge", res.method)
        self.assertTrue(res.ok)
        self.assertEqual(64, res.freed)
        self.assertEqual([], fake.moved, "永久删除不应再碰回收站")
        self.assertFalse(f.exists())

    def test_purge_is_session_only(self):
        """永久删除不得记忆成持久默认值(标准 §1.2.2)。"""
        cleaner.set_delete_mode(cleaner.DELETE_MODE_PERMANENT)
        self.assertEqual(cleaner.DELETE_MODE_PERMANENT, cleaner.get_delete_mode())
        cleaner.set_delete_mode(cleaner.DELETE_MODE_TRASH)

        # 批次 4:删除策略状态与入口随实现搬到 engine,源码门禁改读归属模块。
        source = (Path(cleaner.__file__).parent / "engine" / "targets.py").read_text("utf-8")
        self.assertNotIn("load_delete_mode_pref", source,
                         "不应再有「启动读配置」的路径")
        self.assertIn("_DELETE_MODE = DELETE_MODE_TRASH", source,
                      "启动默认值必须是回收站")
        self.assertNotIn('"delete_mode"', source, "不得把永久删除写进配置")

    def test_hard_block_roots_and_system_dirs(self):
        cases = {
            "": "空路径",
            "C:/": "盘符根目录",
            "D:\\": "盘符根目录",
            "//server/share": "网络共享根目录",
            "C:/Windows": "系统关键目录",
            "C:/Windows/System32": "系统关键目录",
            "C:/Windows/System32/x.dll": "系统关键目录",
            "C:/Program Files": "系统关键目录",
            "C:/Program Files/x.exe": "系统关键目录",
            "C:/ProgramData": "系统关键目录",
        }
        for path, expect in cases.items():
            with self.subTest(path=path):
                self.assertEqual(expect, cleaner.delete_block_reason(path))
        # 真垃圾目录不能被误伤
        self.assertEqual("", cleaner.delete_block_reason("C:/Windows/Temp/a.tmp"))

    def test_blocked_protected_prefix(self):
        guard = self.tmp / "WPSDrive"
        target = _write(guard / "合同.docx")
        prefixes = list(mp.PROTECT_PREFIXES) + [str(guard)]
        fake = _FakeTrash()
        with mock.patch.object(mp, "PROTECT_PREFIXES", prefixes), self.trash_env(fake):
            res = cleaner.delete_one(target)
            res_purge = cleaner.delete_one(target, policy=cleaner.DeletePolicy.PURGE)
        self.assertFalse(res.ok)
        self.assertEqual("blocked", res.method)
        self.assertEqual("本机保护前缀", res.reason)
        self.assertFalse(res_purge.ok, "永久删除同样必须被拦")
        self.assertEqual([], fake.moved)
        self.assertTrue(target.exists())

    def test_blocked_protected_names(self):
        target = _write(self.tmp / "cache" / "desktop.ini")
        with mock.patch.object(engine_targets, "trash_supported", return_value=False):
            res = cleaner.delete_one(target, policy=cleaner.DeletePolicy.PURGE)
        self.assertEqual("系统保护文件名", res.reason)
        self.assertTrue(target.exists())

    def test_empty_whitelist_cannot_bypass(self):
        """传 whitelist={} 不能把默认扩展名保护「洗掉」(标准 §1.3)。"""
        target = _write(self.tmp / "cache" / ".env")
        for wl in ({}, {"extensions": [], "path_prefixes": []}, None):
            with self.subTest(whitelist=wl):
                res = cleaner.delete_one(
                    target, policy=cleaner.DeletePolicy.PURGE,
                    ctx=cleaner.DeleteContext(whitelist=wl),
                )
                self.assertFalse(res.ok)
                self.assertEqual("白名单", res.reason)
        self.assertTrue(target.exists())

    def test_protection_exception_is_fail_closed(self):
        """保护判定抛异常 → blocked + WARNING,不得冒泡(标准 §2.1)。"""
        target = _write(self.tmp / "cache" / "c.bin")
        boom = mock.Mock(side_effect=RuntimeError("boom"))
        with mock.patch.object(cleaner._mp, "is_protected", boom), \
                mock.patch.object(cleaner._mp, "is_allowlisted", boom), \
                mock.patch.object(engine_targets, "trash_supported", return_value=False):
            reason = cleaner.delete_block_reason(str(target))
            res = cleaner.delete_one(target, policy=cleaner.DeletePolicy.PURGE)
        self.assertIn(reason, ("本机保护前缀", "保护判定失败(保守)"))
        self.assertFalse(res.ok)
        self.assertEqual("blocked", res.method)
        self.assertTrue(target.exists(), "保护判定异常时绝不能删文件")

    def test_protection_chain_exception_returns_conservative_reason(self):
        """目标级判定整体抛异常时,入口要给出「保守」原因而不是冒泡。"""
        target = _write(self.tmp / "cache" / "c2.bin")
        with mock.patch.object(engine_targets, "is_protected_path",
                               side_effect=RuntimeError("boom")):
            reason = cleaner.delete_block_reason(str(target))
        self.assertEqual("保护判定失败(保守)", reason)

    def test_recycle_dir_keeps_protected_children(self):
        """回收站模式删目录:受保护子项保留并计入 skipped。"""
        root = self.tmp / "appcache"
        keep = _write(root / "sub" / ".env", 8)
        junk = _write(root / "sub" / "blob.bin", 16)
        fake = _FakeTrash()
        with self.trash_env(fake):
            res = cleaner.delete_one(root)
        self.assertEqual("recycle", res.method)
        self.assertGreaterEqual(res.skipped, 1)
        self.assertIn(str(junk), fake.moved)
        self.assertNotIn(str(keep), fake.moved)
        self.assertTrue(keep.exists(), "受保护子项必须留在原地")
        self.assertEqual(1, res.removed)

    def test_purge_dir_keeps_protected_children(self):
        root = self.tmp / "appcache2"
        keep = _write(root / "sub" / ".env", 8)
        junk = _write(root / "sub" / "blob.bin", 16)
        with mock.patch.object(engine_targets, "trash_supported", return_value=False):
            res = cleaner.delete_one(root, policy=cleaner.DeletePolicy.PURGE)
        self.assertEqual("purge", res.method)
        self.assertFalse(junk.exists())
        self.assertTrue(keep.exists())
        self.assertGreaterEqual(res.skipped, 1)
        self.assertEqual(16, res.freed)

    def test_delete_many_classifies_results(self):
        ok_file = _write(self.tmp / "cache" / "1.bin", 8)
        guard = self.tmp / "Keep"
        blocked_file = _write(guard / "2.bin", 8)
        prefixes = list(mp.PROTECT_PREFIXES) + [str(guard)]
        fake = _FakeTrash()
        with mock.patch.object(mp, "PROTECT_PREFIXES", prefixes), self.trash_env(fake):
            results = cleaner.delete_many([ok_file, blocked_file])
        by_path = {r.path: r for r in results}
        self.assertEqual("recycle", by_path[str(ok_file)].method)
        self.assertEqual("blocked", by_path[str(blocked_file)].method)
        self.assertTrue(blocked_file.exists())

    def test_dry_run_changes_nothing(self):
        root = self.tmp / "dry"
        f = _write(root / "x.bin", 12)
        with mock.patch.object(engine_targets, "trash_supported", return_value=False):
            res = cleaner.delete_one(
                root, policy=cleaner.DeletePolicy.PURGE,
                ctx=cleaner.DeleteContext(dry_run=True),
            )
        self.assertTrue(res.ok)
        self.assertEqual("dry-run", res.reason)
        self.assertTrue(f.exists(), "dry-run 不得删除任何文件")

    def test_null_profile_is_conservative(self):
        """保护档案缺失 → 一律受保护 + 保守模式(标准 §2.2.2)。"""
        target = _write(self.tmp / "cache" / "d.bin")
        with mock.patch.object(engine_targets, "_mp", cleaner._NullProfile()):
            self.assertTrue(cleaner.profile_conservative())
            self.assertTrue(engine_targets._mp.is_protected(str(target)))
            res = cleaner.delete_one(target, policy=cleaner.DeletePolicy.PURGE)
        self.assertFalse(res.ok)
        self.assertTrue(target.exists())

    def test_engine_clean_paths_uses_entry(self):
        f = _write(self.tmp / "cache" / "e.bin", 12)
        engine = cleaner.Cleaner(log_callback=lambda *a, **k: None,
                                 whitelist=cleaner.load_whitelist())
        fake = _FakeTrash()
        with self.trash_env(fake):
            stats = engine.clean_paths([str(f)])
        self.assertEqual(1, stats["removed"])
        self.assertEqual(12, stats["recycled"])
        self.assertEqual(0, stats["freed"])
        self.assertIn(str(f), fake.moved)

    def test_file_sync_default_uses_entry(self):
        from file_sync import SyncEngine

        f = _write(self.tmp / "sync" / "f.bin", 4)
        fake = _FakeTrash()
        with self.trash_env(fake):
            ok = SyncEngine()._delete_path(str(f), False)
        self.assertTrue(ok)
        self.assertIn(str(f), fake.moved)

    def test_atomic_copy_keeps_old_file_on_failure(self):
        """覆盖失败不丢旧文件(顺带修掉入口外的先删后拷)。"""
        dest = _write(self.tmp / "dest.bin", 4)
        ok = cleaner.atomic_copy(str(self.tmp / "missing.bin"), str(dest), overwrite=True)
        self.assertFalse(ok)
        self.assertTrue(dest.exists(), "源文件缺失时不得破坏目标文件")
        src = _write(self.tmp / "src.bin", 10)
        self.assertTrue(cleaner.atomic_copy(str(src), str(dest), overwrite=True))
        self.assertEqual(10, dest.stat().st_size)


# ====================== 2. 保护判定 fail-closed ======================

WINDOWS_ENV = {
    "APPDATA": r"C:\Users\tester\AppData\Roaming",
    "LOCALAPPDATA": r"C:\Users\tester\AppData\Local",
    "USERPROFILE": r"C:\Users\tester",
    "TEMP": r"C:\Users\tester\AppData\Local\Temp",
    "TMP": r"C:\Users\tester\AppData\Local\Temp",
    "PROGRAMFILES": r"C:\Program Files",
    "PROGRAMDATA": r"C:\ProgramData",
    "SystemDrive": "C:",
}

_ENV_KEYS = tuple(WINDOWS_ENV) + ("ROAMING",)


class MachineProfileTests(_BaseTest):
    def test_no_roaming_variable_left(self):
        """规则源头必须写 %APPDATA%,不允许别名方案(标准 §2.3.2)。"""
        import ast as _ast

        source = (Path(cleaner.__file__).parent / "machine_profile.py").read_text("utf-8")
        tree = _ast.parse(source)
        literals = [n.value for n in _ast.walk(tree)
                    if isinstance(n, _ast.Constant) and isinstance(n.value, str)]
        offenders = [s for s in literals if "%ROAMING%" in s.upper()]
        self.assertEqual([], offenders, "规则里不得再出现 %ROAMING%")
        self.assertNotIn("ENV_ALIASES", source, "禁止用别名方案绕过")
        self.assertEqual([], [p for p in mp.PROTECT_PREFIXES if "%ROAMING%" in p.upper()])
        self.assertEqual([], [p for p in mp.unresolved_prefixes() if "ROAMING" in p.upper()])

    def test_all_rules_resolve_on_windows_env(self):
        with mock.patch.dict(os.environ, WINDOWS_ENV):
            unresolved = [p for p in mp.PROTECT_PREFIXES
                          if mp.has_unresolved_vars(mp.expand(p))]
            self.assertEqual([], unresolved)
            bad = []
            for spec in mp.MACHINE_TARGETS:
                for key in ("paths", "supports"):
                    for raw in spec.get(key) or []:
                        if mp.has_unresolved_vars(mp.expand(raw)):
                            bad.append((spec.get("id"), raw))
            self.assertEqual([], bad)
            mp.validate_rules(strict_env=True)   # Windows 口径:必须全部可解析

    def test_unknown_variable_raises_at_import(self):
        """规则里写未知变量 → 模块加载直接抛错(标准 §2.3.4)。"""
        source = (Path(cleaner.__file__).parent / "machine_profile.py").read_text("utf-8")
        broken = source.replace(
            "PROTECT_PREFIXES = [\n",
            'PROTECT_PREFIXES = [\n    r"%NOT_EXIST%\\Some\\Path",\n',
            1,
        )
        namespace = {"__name__": "machine_profile_broken", "__file__": "machine_profile.py"}
        with self.assertRaises(ValueError) as ctx:
            exec(compile(broken, "machine_profile_broken", "exec"), namespace)
        self.assertIn("NOT_EXIST", str(ctx.exception))

    def test_unresolved_variable_is_fail_closed(self):
        saved = {k: os.environ.pop(k, None) for k in _ENV_KEYS}
        try:
            self.assertTrue(mp.unresolved_prefixes())
            self.assertTrue(mp.is_protected(r"D:\Anywhere\kingsoft\office6\backup.dat"))
            self.assertFalse(mp.is_protected(r"D:\Anywhere\other\backup.dat"))
        finally:
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v

    def test_is_protected_accepts_injection(self):
        prefixes = [r"D:\X\Documents"]
        self.assertTrue(mp.is_protected(r"D:\X\Documents\a.txt", prefixes=prefixes))
        self.assertFalse(mp.is_protected(r"D:\X\Documents\a.txt",
                                        prefixes=[r"D:\X\Desktop"]))
        self.assertFalse(mp.is_protected(r"D:\X\Documents\a.txt",
                                        prefixes=prefixes,
                                        allowlist=[r"D:\X\Documents\a.txt"]))

    def test_is_protected_never_raises(self):
        """规则损坏时只能「更保守」,不能抛异常(标准 §2.1)。"""
        with mock.patch.object(mp, "_compiled_protection",
                               side_effect=RuntimeError("broken rules")):
            self.assertTrue(mp.is_protected(r"C:\Users\tester\Documents\x.txt"))
            self.assertFalse(mp.is_allowlisted(r"C:\Users\tester\Documents\x.txt"))

    def test_prefix_match_has_separator_boundary(self):
        prefixes = [r"C:\Tools\npm"]
        self.assertTrue(mp.is_protected(r"C:\Tools\npm\a.js", prefixes=prefixes))
        self.assertFalse(mp.is_protected(r"C:\Tools\npm-cache\a.js", prefixes=prefixes))


# ====================== 3. 回收站确认等待(不再死锁) ======================

class _FakeParent:
    """只记录/执行 after 回调的假父窗口。"""

    def __init__(self, run_immediately=False):
        self.calls = []
        self.run_immediately = run_immediately

    def after(self, delay, cb, *args):
        self.calls.append(cb)
        if self.run_immediately:
            cb(*args)
        return "after#1"


class _FakeVar:
    def __init__(self, value):
        self._value = value

    def get(self):
        return self._value


class _FakeCleaner:
    def __init__(self, result):
        self.result = result

    def clean_all(self, selected):
        return dict(self.result)


def _make_tab(parent, logs):
    tab = object.__new__(cleaner.CleanerTab)
    tab.parent = parent
    tab.log = lambda msg, *a, **k: logs.append(msg)
    tab._selected_drive = lambda: "C"
    tab.empty_recycle_var = _FakeVar(1)
    tab._clean_done = lambda: None
    return tab


class RecycleWaitTests(_BaseTest):
    def test_event_created_before_after(self):
        parent = _FakeParent(run_immediately=True)   # 主线程抢跑:旧实现会永久阻塞
        tab = _make_tab(parent, [])
        seen = {}

        def _confirm(_size):
            seen["event_ready"] = getattr(tab, "_rb_event", None) is not None
            tab._rb_success = True
            if seen["event_ready"]:
                tab._rb_event.set()

        tab._confirm_and_empty_recycle = _confirm
        with mock.patch.object(junk_page, "_RB_CONFIRM_TIMEOUT", 0.5):
            done = {}

            def _run():
                done["ok"] = tab._request_recycle_empty(0)

            worker = threading.Thread(target=_run, daemon=True)
            worker.start()
            worker.join(3.0)
        self.assertTrue(seen.get("event_ready"))
        self.assertFalse(worker.is_alive(), "不得永久 wait")
        self.assertTrue(done.get("ok"))

    def test_wait_times_out(self):
        tab = _make_tab(_FakeParent(), [])
        with mock.patch.object(junk_page, "_RB_CONFIRM_TIMEOUT", 0.2):
            started = time.time()
            ok = tab._request_recycle_empty(0)
            elapsed = time.time() - started
        self.assertFalse(ok)
        self.assertLess(elapsed, 2.0, "超时时间必须生效")

    def test_clean_worker_always_schedules_done(self):
        parent = _FakeParent()
        logs = []
        tab = _make_tab(parent, logs)
        tab.cleaner = _FakeCleaner({"freed": 0, "removed": 2, "recycled": 100,
                                    "errors": 0, "skipped": 0})
        with mock.patch.object(junk_page, "_RB_CONFIRM_TIMEOUT", 0.2):
            tab._clean_worker(["target"])
        self.assertTrue(any(cb == tab._clean_done for cb in parent.calls),
                        "超时路径也必须调度 _clean_done")

    def test_clean_done_mentions_recycle_bin(self):
        tab = _make_tab(_FakeParent(), [])
        tab.busy = True
        for name in ("scan_btn", "clean_btn", "cancel_btn"):
            setattr(tab, name, mock.Mock())
        tab.set_status = lambda *a, **k: None
        tab._refresh_list = lambda *a, **k: None
        tab._refresh_disk = lambda *a, **k: None
        tab._update_cleanable_summary = lambda *a, **k: None
        tab._set_drive_enabled = lambda *a, **k: None
        tab.scan_results = {}
        tab._clean_result = {"recycled": 3 * 1024 * 1024, "freed": 0}
        with mock.patch.object(junk_page.messagebox, "showinfo") as info:
            cleaner.CleanerTab._clean_done(tab)   # 调真实实现,不是 _make_tab 里的替身
        text = info.call_args[0][1]
        self.assertIn("回收站", text)
        self.assertIn("清空回收站", text)


# ====================== 4. 文案与策略一致 ======================

class PolicyTextTests(unittest.TestCase):
    def test_action_text_follows_policy(self):
        with mock.patch.object(engine_targets, "trash_supported", return_value=True):
            self.assertIn("回收站", cleaner.delete_action_text(cleaner.DELETE_MODE_TRASH))
            purge_text = cleaner.delete_action_text(cleaner.DELETE_MODE_PERMANENT)
        self.assertIn("永久删除", purge_text)
        self.assertIn("不可恢复", purge_text)

    def test_overview_and_settings_derive_from_policy(self):
        root = Path(cleaner.__file__).parent
        for relpath, token in (("ui/pages/overview.py", "get_delete_mode"),
                               ("ui/pages/settings.py", "get_delete_mode")):
            source = (root / relpath).read_text("utf-8")
            self.assertIn(token, source, f"{relpath} 文案必须由策略派生")
            self.assertNotIn("删除默认移入回收站，可恢复。", source)


# ====================== 5. 复检 E1/E2/E4/E5 回归 ======================

class HardBlockNormalizationTests(unittest.TestCase):
    """E1:先归一化(.. / . / 长路径前缀 / 大小写)再判定系统目录。"""

    def test_variants_are_blocked(self):
        cases = [
            "C:/Windows/../Windows/System32/x.dll",
            "C:/./Windows/System32/x.dll",
            "C:/Windows/Temp/../../Windows/System32/x.dll",
            r"\\?\C:\Windows\System32\x.dll",
            r"C:\Windows\System32\..\System32\x.dll",
            "c:/windows/system32/X.DLL",
            "C:\\Windows\\System32\\",
            "C:/ProgramData",
            "C:/Program Files/x.exe",
            "C:/Program Files (x86)/x.exe",
            "//server/share",
            "C:/",
            # 设备/长路径前缀
            r"\\.\C:\Windows\System32\x.dll",
            r"//?/C:/Windows/System32/x.dll",
            r"\\?\UNC\server\share",
            # 分量尾随空格 / 尾随点(Win32 解析时会丢弃)
            "C:\\Windows\\System32 \\x.dll",
            "C:\\Windows\\System32.\\x.dll",
            "C:/Windows/System32 /config/SAM",
            "C:/ProgramData ./Microsoft/Crypto/keys/x",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertNotEqual("", cleaner.delete_block_reason(path),
                                    f"{path} 未被拒绝")

    def test_drive_relative_paths_blocked(self):
        """R1:`C:Windows\\...` 这类盘符相对写法必须拒绝(目标不可靠)。"""
        for path in (r"C:Windows\System32\x.dll",
                     r"\\?\C:Windows\System32\x.dll",
                     r"\\.\C:Windows\System32\x.dll",
                     "C:Windows/System32/x.dll"):
            with self.subTest(path=path):
                self.assertEqual("盘符相对路径", cleaner.delete_block_reason(path))
        # 正常绝对路径不受影响
        self.assertEqual("", cleaner.delete_block_reason(r"C:\Windows\Temp\a.tmp"))
        self.assertEqual("", cleaner.delete_block_reason("/tmp/cache/a.bin"))

    def test_legit_targets_not_blocked(self):
        """E2:既有清理目标必须仍可清理(不能一刀切封死整子树)。"""
        for path in (
            r"C:\Windows\Temp\a.tmp",
            r"C:\Windows\SoftwareDistribution\Download\x.cab",
            r"C:\Windows\System32\DriverStore\Temp\x.tmp",
            r"C:\Windows\System32\bitslogfile.txt",
            r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue\a.wer",
            r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\x.db",
            r"C:\ProgramData\Microsoft\Windows Defender\LocalCopy\x.bin",
            r"C:\ProgramData\Microsoft\Windows Defender\Quarantine\ResourceData\x",
        ):
            with self.subTest(path=path):
                self.assertEqual("", cleaner.delete_block_reason(path))

    def test_sensitive_paths_still_blocked(self):
        for path in (r"C:\ProgramData\Microsoft\Crypto\keys\x",
                     r"C:\Windows\System32\config\SAM",
                     r"C:\Program Files\App\a.exe"):
            with self.subTest(path=path):
                self.assertEqual("系统关键目录", cleaner.delete_block_reason(path))


class CleanTargetsStillWorkTests(_BaseTest):
    """E2:这 6 个目标曾被过度封锁成永久 0 删除。"""

    AFFECTED = ("dx_shader", "wer_reports", "defender_history",
                "defender_localcopy", "defender_quarantine", "bitlog")

    def test_affected_targets_are_not_hard_blocked(self):
        seen = set()
        for target in cleaner.CLEAN_TARGETS:
            if target.id not in self.AFFECTED:
                continue
            seen.add(target.id)
            for raw in target.paths or []:
                path = str(cleaner.expand_path(raw))
                with self.subTest(target=target.id, path=path):
                    self.assertEqual("", cleaner.delete_block_reason(path),
                                     f"{target.id} 仍被硬拒绝:{path}")
        self.assertEqual(set(self.AFFECTED), seen, "清理项 id 变了,测试需同步")

    def test_protected_file_inside_target_still_kept(self):
        """能删 ≠ 全删:目标目录里的 .env 依然受保护。"""
        env_file = _write(self.tmp / "wer" / ".env")
        junk = _write(self.tmp / "wer" / "a.wer")
        self.assertEqual("白名单", cleaner.delete_block_reason(str(env_file)))
        self.assertEqual("", cleaner.delete_block_reason(str(junk)))


class ProfileValidationTests(unittest.TestCase):
    """E4:校验 paths/roots/scan_roots;生产启用 strict_env;诊断不丢。"""

    def test_invalid_roots_rejected(self):
        spec = {"id": "bad_roots", "roots": ["%NOT_EXIST%\\x"], "paths": []}
        with mock.patch.object(mp, "MACHINE_TARGETS", list(mp.MACHINE_TARGETS) + [spec]):
            with self.assertRaises(ValueError) as ctx:
                mp.validate_rules()
        self.assertIn("bad_roots", str(ctx.exception))
        self.assertIn("NOT_EXIST", str(ctx.exception))

    def test_invalid_scan_roots_rejected(self):
        spec = {"id": "bad_scan", "scan_roots": ["%NOT_EXIST%\\y"], "paths": []}
        with mock.patch.object(mp, "MACHINE_TARGETS", list(mp.MACHINE_TARGETS) + [spec]):
            with self.assertRaises(ValueError):
                mp.validate_rules()

    def test_phantom_supports_not_validated(self):
        spec = {"id": "fake_supports", "supports": ["%NOT_EXIST%\\z"], "paths": []}
        with mock.patch.object(mp, "MACHINE_TARGETS", list(mp.MACHINE_TARGETS) + [spec]):
            mp.validate_rules()          # 该键不参与校验,不应抛错

    def test_strict_env_wired_for_windows(self):
        source = Path(mp.__file__).read_text("utf-8")
        self.assertIn('strict_env=(sys.platform == "win32")', source)
        saved = {k: os.environ.pop(k, None) for k in _ENV_KEYS}
        try:
            with self.assertRaises(ValueError):
                mp.validate_rules(strict_env=True)
        finally:
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v

    def test_strict_env_covers_machine_targets(self):
        """E4:paths/roots/scan_roots 也要参与 strict_env 校验。"""
        spec = {"id": "unresolved_target", "paths": [r"%APPDATA%\\x"]}
        saved = {k: os.environ.pop(k, None) for k in _ENV_KEYS}
        try:
            with mock.patch.object(mp, "MACHINE_TARGETS",
                                   list(mp.MACHINE_TARGETS) + [spec]):
                with self.assertRaises(ValueError) as ctx:
                    mp.validate_rules(strict_env=True)
            message = str(ctx.exception)
            self.assertIn("unresolved_target", message)
            self.assertIn("paths", message)
        finally:
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v

    def test_profile_state_distinguishes_missing_and_invalid(self):
        """E5:缺失与校验失败必须给出不同说明。"""
        self.assertTrue(hasattr(cleaner, "profile_missing"))
        self.assertTrue(hasattr(cleaner, "profile_note"))
        with mock.patch.object(engine_targets, "_PROFILE_LOAD_STATE", "invalid"), \
                mock.patch.object(engine_targets, "_PROFILE_IMPORT_ERROR",
                                  "ValueError: PROTECT_PREFIXES[3]: 含非标准变量"), \
                mock.patch.object(engine_targets, "_mp", cleaner._NullProfile()):
            note = cleaner.profile_note()
            self.assertIn("校验失败", note)
            self.assertIn("PROTECT_PREFIXES[3]", note)
            self.assertNotIn("未找到", note)
        with mock.patch.object(engine_targets, "_PROFILE_LOAD_STATE", "missing"), \
                mock.patch.object(engine_targets, "_PROFILE_IMPORT_ERROR", ""), \
                mock.patch.object(engine_targets, "_mp", cleaner._NullProfile()):
            note = cleaner.profile_note()
            self.assertIn("未找到", note)

    def test_diagnostic_available(self):
        self.assertTrue(hasattr(cleaner, "profile_diagnostic"))
        self.assertIsInstance(cleaner.profile_diagnostic(), str)


class ConservativeBannerTests(unittest.TestCase):
    """E5:保守模式横幅必须在顶部并带诊断。"""

    def test_banner_is_top_row(self):
        source = (Path(cleaner.__file__).parent / "ui" / "app.py").read_text("utf-8")
        self.assertIn("next_row", source)
        self.assertNotIn("banner.grid(row=3", source,
                         "横幅不能落在底部行(旧实现是 row=3)")
        self.assertIn("profile_diagnostic", source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
