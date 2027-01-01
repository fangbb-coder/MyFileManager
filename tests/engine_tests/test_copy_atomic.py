"""批次 2(P1):copy_file 原子替换用例(fix-plan 2.4 / 标准 §1.1)。

实现在引擎层 cleaner.atomic_copy:先写同目录临时文件,再 os.replace 覆盖。
这里锁住两个性质:
  1. copy2 中途失败时,目标旧文件内容保持不变(不会被「先删后拷」弄丢);
  2. 失败后不残留临时文件。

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

import fm_utils


class AtomicCopyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="copy_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _write(self, name: str, data: bytes) -> Path:
        path = self.tmp / name
        path.write_bytes(data)
        return path

    def test_failure_keeps_old_target_and_no_temp_left(self):
        src = self._write("src.bin", b"new-content")
        dst = self._write("dst.bin", b"old-content")

        with mock.patch("shutil.copy2", side_effect=OSError("磁盘已满")):
            ok = fm_utils.copy_file(str(src), str(dst), overwrite=True)

        self.assertFalse(ok)
        self.assertEqual(b"old-content", dst.read_bytes(),
                         "复制失败时目标旧文件必须原样保留")
        leftovers = list(self.tmp.glob(dst.name + ".*"))
        self.assertEqual([], leftovers, f"不得残留临时文件: {leftovers}")

    def test_success_replaces_content(self):
        src = self._write("src.bin", b"new-content")
        dst = self._write("dst.bin", b"old-content")

        self.assertTrue(fm_utils.copy_file(str(src), str(dst), overwrite=True))
        self.assertEqual(b"new-content", dst.read_bytes())
        self.assertEqual([], list(self.tmp.glob(dst.name + ".*")))

    def test_no_overwrite_keeps_target(self):
        src = self._write("src.bin", b"new-content")
        dst = self._write("dst.bin", b"old-content")

        self.assertFalse(fm_utils.copy_file(str(src), str(dst), overwrite=False))
        self.assertEqual(b"old-content", dst.read_bytes())


if __name__ == "__main__":
    unittest.main(verbosity=2)
