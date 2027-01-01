"""启动崩溃回归:windowed exe 下 stdout 不可用时 main() 也必须活着走到 GUI。

背景(移植自 GitHub master `c1d4a7f`,master HEAD `8037cef`):
`console=False` 打包后 `sys.stdout` 是 None 或已被关闭的流,`main()` 在 GUI
创建之前打的那几行提示如果直接 `print`,会抛 AttributeError / ValueError,
进程在建窗口前静默结束 —— 用户看到的就是「双击无反应」。

本文件用三层验证,全部不依赖真实 GUI 与 Windows:
  1. 静态门禁:`main()` 里不允许出现裸 `print(` 调用(必须走 `_safe_print`);
  2. 单元层:`_stdout_usable()` / `_safe_print()` 在 None / 已关闭流下的行为;
  3. 端到端:子进程把 stdout 换成已关闭的流后跑 `main()`,退出码必须为 0。

运行: python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import ast
import io
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

import cleaner


class _ClosedStream:
    """模拟已被关闭的 stdout:任何写入都抛 ValueError,和真实关闭流一致。"""

    def write(self, _text):
        raise ValueError("I/O operation on closed file")

    def flush(self):
        raise ValueError("I/O operation on closed file")


class StartupNoBarePrint(unittest.TestCase):
    """静态门禁:启动路径不允许裸 print(打包版会把进程打断)。"""

    def test_main_has_no_bare_print(self):
        tree = ast.parse(Path(cleaner.__file__).read_text(encoding="utf-8"))
        mains = [n for n in tree.body
                 if isinstance(n, ast.FunctionDef) and n.name == "main"]
        self.assertEqual(1, len(mains), "未找到唯一的 main() 入口")
        bare = [n.lineno for n in ast.walk(mains[0])
                if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name) and n.func.id == "print"]
        self.assertEqual([], bare,
                         f"main() 仍有裸 print(第 {bare} 行),打包版会启动崩溃;"
                         f"请改用 _safe_print")

    def test_safe_print_helper_exists(self):
        self.assertTrue(callable(getattr(cleaner, "_safe_print", None)))
        self.assertTrue(callable(getattr(cleaner, "_stdout_usable", None)))


class SafePrintUnit(unittest.TestCase):
    def test_stdout_none_is_not_usable(self):
        with mock.patch.object(sys, "stdout", None):
            self.assertFalse(cleaner._stdout_usable())
            # 不抛异常即为通过(master 的 AttributeError 场景)
            cleaner._safe_print("启动提示")

    def test_closed_stdout_is_not_usable_and_never_raises(self):
        with mock.patch.object(sys, "stdout", _ClosedStream()):
            self.assertFalse(cleaner._stdout_usable())
            cleaner._safe_print("启动提示", 1, sep="-")

    def test_usable_stdout_keeps_printing(self):
        buf = io.StringIO()
        with mock.patch.object(sys, "stdout", buf):
            self.assertTrue(cleaner._stdout_usable())
            cleaner._safe_print("hello", "world")
        self.assertEqual("hello world\n", buf.getvalue())

    def test_degraded_path_writes_log(self):
        with mock.patch.object(sys, "stdout", None), \
                mock.patch.object(cleaner._logger, "info") as log:
            cleaner._safe_print("已降级")
        log.assert_called_once()
        self.assertIn("已降级", str(log.call_args))


class StartupSubprocess(unittest.TestCase):
    """端到端:stdout 不可用时 main() 仍要正常返回(修前会抛异常退出)。"""

    def _run_main(self, stub: str) -> subprocess.CompletedProcess:
        # _safe_input 打桩:本文件只验证「提示行的 print」,不牵扯交互读取
        code = (
            "import io, sys\n"
            "buf = io.StringIO(); buf.close(); sys.stdout = buf\n"
            "sys.argv = ['cleaner.py', '--cli']\n"
            "import cleaner\n"
            "cleaner._safe_input = lambda *a, **k: ''\n"
            f"{stub}"
            "cleaner.main()\n"
            "sys.stderr.write('MAIN_RETURNED\\n')\n"
        )
        return subprocess.run([sys.executable, "-c", code], cwd=str(REPO_ROOT),
                              stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=180)

    def test_main_survives_closed_stdout_non_admin(self):
        """非管理员分支(启动时必打的 5 行提示)不再打断进程。"""
        out = self._run_main("cleaner.is_admin = lambda: False\n")
        self.assertEqual(0, out.returncode,
                         f"stdout 关闭时 main() 崩溃:\n{out.stderr[-2000:]}")
        self.assertIn("MAIN_RETURNED", out.stderr)

    def test_main_survives_closed_stdout_conservative_profile(self):
        """保守模式分支(GUI 之前最早的一段提示)同样不能崩。"""
        stub = (
            "cleaner.profile_conservative = lambda: True\n"
            "cleaner.profile_note = lambda: '测试:档案未加载'\n"
            "cleaner.profile_diagnostic = lambda: '第3行:变量解析失败'\n"
            "cleaner.is_admin = lambda: False\n"
        )
        out = self._run_main(stub)
        self.assertEqual(0, out.returncode,
                         f"保守模式提示把进程打断了:\n{out.stderr[-2000:]}")
        self.assertIn("MAIN_RETURNED", out.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
