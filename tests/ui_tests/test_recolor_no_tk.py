"""UI:无 tkinter 环境下主题重着色的回归测试。

历史 bug:ui/theme/recolor.py 的 `recolor_tree` 里用 `isinstance(widget, tk.Button)`
判断按钮白字,但模块从未导入 `tk`。走到带 `fg` 的控件时抛 NameError,又被外层
`except Exception: return` 吞掉,表现为「主题切换后颜色完全不重着」(静默失效),
而不是显式报错。

做法与 tests/static/test_engine_import.py 一致:子进程里把 `tkinter` 置为不可导入
(`sys.modules['tkinter'] = None`),再用桩 widget 走一遍 `recolor_tree`。
"""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# 子进程脚本:屏蔽 tkinter 后导入模块并跑一次重着色。
_NO_TK_CHILD = '''
import sys
sys.modules["tkinter"] = None

from ui.theme import recolor


class _StubWidget:
    """最小控件桩:只实现 recolor_tree 用到的接口。"""

    def __init__(self, wclass="Frame", **colors):
        self._wclass = wclass
        self._colors = dict(colors)
        self._updates = {}
        self.children = []

    def cget(self, opt):
        return self._colors[opt]

    def configure(self, **kw):
        self._colors.update(kw)
        self._updates.update(kw)

    def winfo_class(self):
        return self._wclass

    def winfo_children(self):
        return self.children


color_map = {"#f0f0f0": "#111111", "#ffffff": "#000000", "#333333": "#eeeeee"}
child = _StubWidget(wclass="Button", bg="#f0f0f0", fg="#ffffff")
root = _StubWidget(bg="#f0f0f0", fg="#333333")
root.children = [child]

recolor.recolor_tree(root, color_map)

print("ROOT_BG", root._updates.get("bg", ""))
print("ROOT_FG", root._updates.get("fg", ""))
print("CHILD_BG", child._updates.get("bg", ""))
# 真实 tkinter 是模块(有 __name__);垫片是实例,借此确认走的是无 tkinter 分支。
print("TK_NAME", getattr(recolor.tk, "__name__", "<shim>"))
'''


def _run_child():
    return subprocess.run(
        [sys.executable, "-c", _NO_TK_CHILD], cwd=str(REPO_ROOT),
        capture_output=True, text=True, timeout=180,
    )


class RecolorWithoutTkinterTest(unittest.TestCase):
    def test_module_imports_without_tkinter(self):
        """无 tkinter 时 ui.theme.recolor 必须可导入(不能有顶层硬依赖)。"""
        out = _run_child()
        self.assertEqual(0, out.returncode,
                         f"无 tkinter 环境导入 ui.theme.recolor 失败:\n{out.stderr}")
        # 确认真的是垫片路径（tkinter 在子进程里被 sys.modules 屏蔽）
        self.assertIn("TK_NAME <shim>", out.stdout)

    def test_button_branch_does_not_raise_name_error(self):
        """桩对象走到 `isinstance(widget, tk.Button)` 分支不抛 NameError。"""
        out = _run_child()
        # 桩控件带 fg,必须先经过按钮判断这一行;NameError 会让 recolor_tree
        # 整体提前 return,于是下面三项都会是空串。
        self.assertIn("ROOT_FG #eeeeee", out.stdout,
                      f"fg 未按色表改写,recolor_tree 在按钮判断处提前中断:\n{out.stderr}")
        self.assertIn("ROOT_BG #111111", out.stdout,
                      f"bg 未按色表改写,recolor_tree 在按钮判断处提前中断:\n{out.stderr}")
        self.assertIn("CHILD_BG #111111", out.stdout,
                      f"子控件未被重着色,recolor_tree 未完成递归:\n{out.stderr}")
        self.assertEqual(0, out.returncode, f"子进程执行失败:\n{out.stderr}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
