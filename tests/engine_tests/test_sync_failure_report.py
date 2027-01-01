"""批次 2 复查整改:同步复制/更新失败必须记账并如实汇报,不能静默成功。

`batch2-recheck.md` 第 4 节实测过:把 `copy_file` 打桩成 False 后,
`sync_one_way` 仍返回 True,日志只有「同步完成。执行操作数: 0」,目标文件
根本不存在 —— 批处理/定时任务会得到「成功」的假象。

本文件锁住整改后的行为:
  1. 复制失败 → 返回 False + error 日志 + 失败清单有记录,目标文件未被创建;
  2. 更新(覆盖)失败 → 同样记账,旧文件留在原处;
  3. 双向同步两侧失败都记账;
  4. 全部成功时行为不变(返回 True,日志仍是「执行操作数」);
  5. 上一轮的失败不会串到下一轮。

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


class SyncFailureReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sync_fail_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.src = self.tmp / "src"
        self.dst = self.tmp / "dst"
        self.src.mkdir()
        self.dst.mkdir()

    def _engine(self):
        engine = SyncEngine()
        logs: list = []
        engine.set_log_callback(logs.append)
        return engine, logs

    def test_copy_failure_is_reported_not_silent(self):
        """复制失败:返回 False、写 error 日志、目标文件不存在。"""
        _write(self.src / "a.txt", b"aaaa")
        engine, logs = self._engine()
        with mock.patch.object(file_sync, "copy_file", return_value=False):
            ok = engine.sync_one_way(str(self.src), str(self.dst))

        self.assertFalse(ok, "复制失败必须返回 False,否则界面会显示「同步完成」")
        self.assertFalse((self.dst / "a.txt").exists())
        errors = [line for line in logs if "复制失败" in line]
        self.assertEqual(1, len(errors), f"应有一条复制失败日志,实际: {logs}")
        self.assertEqual("a.txt", engine._failures[0]["path"])
        self.assertTrue(any("1 项失败" in line for line in logs),
                        f"收尾汇报应写明失败项数,实际: {logs}")

    def test_overwrite_failure_keeps_old_file_and_reports(self):
        """覆盖失败:旧目标文件保留,且必须记账(不能只报成功)。"""
        _write(self.src / "b.txt", b"NEW-NEW-NEW")
        _write(self.dst / "b.txt", b"OLD")
        engine, logs = self._engine()
        with mock.patch.object(file_sync, "copy_file", return_value=False):
            ok = engine.sync_one_way(str(self.src), str(self.dst))

        self.assertFalse(ok)
        self.assertEqual(b"OLD", (self.dst / "b.txt").read_bytes(),
                         "覆盖失败时旧文件必须原样保留")
        self.assertTrue(any("更新失败" in line for line in logs), logs)
        self.assertEqual("更新", engine._failures[0]["op"])

    def test_two_way_failures_on_both_sides_reported(self):
        dir_a = self.tmp / "a"
        dir_b = self.tmp / "b"
        _write(dir_a / "only_a.txt", b"a")
        _write(dir_b / "only_b.txt", b"b")
        engine, logs = self._engine()
        with mock.patch.object(file_sync, "copy_file", return_value=False):
            ok = engine.sync_two_way(str(dir_a), str(dir_b))

        self.assertFalse(ok)
        ops = sorted(item["path"].split(":")[0] for item in engine._failures)
        self.assertEqual(["A→B", "B→A"], ops)
        self.assertTrue(any("2 项失败" in line for line in logs), logs)

    def test_all_success_keeps_previous_behaviour(self):
        """全成功时返回 True,日志回到「执行操作数」,失败清单为空。"""
        _write(self.src / "c.txt", b"c")
        engine, logs = self._engine()
        ok = engine.sync_one_way(str(self.src), str(self.dst))

        self.assertTrue(ok)
        self.assertTrue((self.dst / "c.txt").exists())
        self.assertEqual([], engine._failures)
        self.assertTrue(any("执行操作数: 1" in line for line in logs), logs)

    def test_failures_do_not_leak_into_next_run(self):
        """上一次的失败清单不能影响下一次同步的结论。"""
        _write(self.src / "d.txt", b"d")
        engine, _ = self._engine()
        with mock.patch.object(file_sync, "copy_file", return_value=False):
            self.assertFalse(engine.sync_one_way(str(self.src), str(self.dst)))
        self.assertTrue(engine.sync_one_way(str(self.src), str(self.dst)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
