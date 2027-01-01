"""P1-5 静态门禁:无 tkinter 环境也必须能导入引擎并跑无头扫描。

做法:子进程里把 `tkinter` 置为不可导入(`sys.modules['tkinter']=None`),
或用影子模块屏蔽 tkinter 后执行 `cleaner.py --scan --json`。
这条检查在「引擎强依赖 GUI」时直接失败(import 期 NameError)。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


class EngineImportGate(unittest.TestCase):
    def test_import_without_tkinter(self):
        import cleaner  # 父进程的期望条数(本机档案可能追加条目)

        expected = str(len(cleaner.CLEAN_TARGETS))
        code = (
            "import sys; sys.modules['tkinter'] = None;"
            "import cleaner;"
            "print(len(cleaner.CLEAN_TARGETS))"
        )
        out = subprocess.run(
            [sys.executable, "-c", code], cwd=str(REPO_ROOT),
            capture_output=True, text=True, timeout=180,
        )
        self.assertEqual(0, out.returncode,
                         f"无 tkinter 环境 import cleaner 失败:\n{out.stderr}")
        self.assertEqual(expected, out.stdout.strip().splitlines()[-1])

    def test_scan_json_without_tkinter(self):
        """影子 tkinter 模块让 TK_AVAILABLE=False,再跑 --scan --json。"""
        with tempfile.TemporaryDirectory(prefix="no_tk_") as shim:
            (Path(shim) / "tkinter.py").write_text(
                "raise ImportError('tkinter disabled for test')\n", encoding="utf-8")
            env = dict(os.environ)
            env["PYTHONPATH"] = shim + (os.pathsep + env["PYTHONPATH"]
                                        if env.get("PYTHONPATH") else "")
            out = subprocess.run(
                [sys.executable, "cleaner.py", "--scan", "--json", "--ids", "user_temp"],
                cwd=str(REPO_ROOT), capture_output=True, text=True,
                timeout=300, env=env,
            )
        self.assertEqual(0, out.returncode,
                         f"无 tkinter 环境 --scan --json 失败:\n{out.stderr[-2000:]}")
        payload = json.loads(out.stdout[out.stdout.index("{"):])
        self.assertIn("results", payload)
        self.assertEqual(["user_temp"], list(payload["results"]))


class TestPackageNameGate(unittest.TestCase):
    """测试包名不得与产品包同名(否则 discover 时互相遮蔽)。

    `python -m unittest discover -s tests` 会用 `tests/` 当 top_level_dir 并把它
    插到 sys.path 最前,`tests/engine/` 或 `tests/ui/` 这类目录会直接遮蔽产品包,
    表现为 `import cleaner` 报 `No module named 'engine.targets'`。
    """

    def test_test_packages_do_not_shadow_product_packages(self):
        product_names = {path.stem for path in REPO_ROOT.glob("*.py")}
        product_names |= {
            path.name for path in REPO_ROOT.iterdir()
            if path.is_dir() and (path / "__init__.py").exists()
        }
        shadowing = [
            sub.name for sub in (REPO_ROOT / "tests").iterdir()
            if sub.is_dir() and (sub / "__init__.py").exists()
            and sub.name in product_names
        ]
        self.assertEqual([], shadowing,
                         "测试包与产品包同名会在 discover 时互相遮蔽,请改名"
                         f"(如 {', '.join(n + '_tests' for n in shadowing)}): {shadowing}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
