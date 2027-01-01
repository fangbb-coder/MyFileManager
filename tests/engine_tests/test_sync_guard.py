"""批次 2(P1):同步引擎的删除防护用例(fix-plan 2.3 / fix-standard §2.3)。

三条防护:
  1. 源目录不存在 + sync_delete=True → 目标文件全部保留,返回 False;
  2. 扫描有文件取不到信息(被占用/无权限)→ 禁止同步删除,同名目标文件保留;
  3. 停止请求触发后不再执行任何删除。

运行: python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import file_sync
from file_sync import SyncEngine


def _write(path: Path, data: bytes = b"x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class SyncGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sync_guard_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.src = self.tmp / "src"
        self.dst = self.tmp / "dst"
        self.src.mkdir()
        self.dst.mkdir()

    def test_missing_source_keeps_destination(self):
        """源目录不存在 + sync_delete=True:目标文件数不变,返回 False。"""
        keep = _write(self.dst / "keep.bin")
        missing = self.tmp / "not_exists"
        ok = SyncEngine().sync_one_way(str(missing), str(self.dst), sync_delete=True)
        self.assertFalse(ok)
        self.assertTrue(keep.exists(), "源目录缺失时绝不能删除目标文件")
        self.assertEqual(1, len(list(self.dst.iterdir())))

    def test_two_way_missing_dir_keeps_files(self):
        keep = _write(self.dst / "keep.bin")
        ok = SyncEngine().sync_two_way(str(self.src), str(self.tmp / "nope"),
                                       sync_delete=True)
        self.assertFalse(ok)
        self.assertTrue(keep.exists())

    def test_scan_error_blocks_sync_delete(self):
        """源端有文件取不到信息 → 不得把目标端同名/多余文件当成可删。"""
        _write(self.src / "a.txt")
        _write(self.src / "locked.txt")
        _write(self.dst / "a.txt")
        extra = _write(self.dst / "extra.txt")

        real_get_file_info = file_sync.get_file_info

        def _flaky(path, *args, **kwargs):
            if str(path).endswith("locked.txt"):
                return None                      # 模拟被占用
            return real_get_file_info(path, *args, **kwargs)

        engine = SyncEngine()
        with mock.patch.object(file_sync, "get_file_info", side_effect=_flaky):
            ok = engine.sync_one_way(str(self.src), str(self.dst), sync_delete=True)

        self.assertTrue(ok, "扫描错误只应禁止删除,不应中断复制")
        self.assertTrue(engine._scan_errors, "未读到的文件必须记录,供界面提示")
        self.assertTrue(extra.exists(), "扫描不完整时不得同步删除")
        self.assertTrue((self.dst / "a.txt").exists())
        self.assertTrue(any("跳过同步删除" in line for line in engine.get_log()))

    def test_stop_requested_before_delete(self):
        """复制的第一批结束后收到停止请求 → 后续删除一律不执行。"""
        _write(self.src / "copy.txt", b"new")
        extra = _write(self.dst / "extra.txt", b"old")

        engine = SyncEngine()
        original = engine._log_message

        def _hook(message, log_type="info"):
            original(message, log_type)
            if str(message).startswith("复制文件"):
                engine._stop_requested = True

        engine._log_message = _hook
        ok = engine.sync_one_way(str(self.src), str(self.dst), sync_delete=True)

        self.assertFalse(ok)
        self.assertTrue(extra.exists(), "停止请求后不得删除任何文件")
        self.assertTrue((self.dst / "copy.txt").exists())

    def test_delete_path_uses_single_entry(self):
        """删除必须经 cleaner.delete_path(唯一入口),不得有旁路。"""
        victim = _write(self.tmp / "victim.bin")
        with mock.patch("cleaner.delete_path", return_value={"ok": True}) as entry:
            ok = SyncEngine()._delete_path(str(victim), False)
        self.assertTrue(ok)
        entry.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
