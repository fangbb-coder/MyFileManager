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

print("IMPORT_OK")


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


# 正分支:按钮白字豁免。桩控件继承 `recolor.tk.Button`(无 tkinter 时即垫片类),
# 让 `isinstance(widget, tk.Button)` 为真,从而走到 preserve_button_text 分支。
_BUTTON_PRESERVE_CHILD = '''
import sys
sys.modules["tkinter"] = None

from ui.theme import recolor


class _StubWidget:
    def __init__(self, **colors):
        self._colors = dict(colors)
        self._updates = {}
        self.children = []

    def cget(self, opt):
        return self._colors[opt]

    def configure(self, **kw):
        self._colors.update(kw)
        self._updates.update(kw)

    def winfo_class(self):
        return "Frame"

    def winfo_children(self):
        return self.children


class _FakeButton(_StubWidget, recolor.tk.Button):
    """真按钮的替身:继承垫片的 Button,isinstance 判定与真 tk.Button 一致。"""

    def winfo_class(self):
        return "Button"


color_map = {"#f0f0f0": "#111111", "#ffffff": "#000000", "#333333": "#eeeeee"}
btn = _FakeButton(bg="#f0f0f0", fg="#ffffff", activeforeground="#ffffff")
plain = _StubWidget(bg="#f0f0f0", fg="#ffffff")
root = _StubWidget(bg="#f0f0f0", fg="#333333")
root.children = [btn, plain]

recolor.recolor_tree(root, color_map)

print("IS_BUTTON", isinstance(btn, recolor.tk.Button))
print("BTN_FG", btn._updates.get("fg", "<未改写>"))
print("BTN_ACTIVE_FG", btn._updates.get("activeforeground", "<未改写>"))
print("BTN_BG", btn._updates.get("bg", "<未改写>"))
print("PLAIN_FG", plain._updates.get("fg", "<未改写>"))
'''


def _run_button_child():
    return subprocess.run(
        [sys.executable, "-c", _BUTTON_PRESERVE_CHILD], cwd=str(REPO_ROOT),
        capture_output=True, text=True, timeout=180,
    )


class RecolorWithoutTkinterTest(unittest.TestCase):
    def test_module_imports_without_tkinter(self):
        """无 tkinter 时 ui.theme.recolor 必须可导入(不能有顶层硬依赖)。"""
        out = _run_child()
        self.assertEqual(0, out.returncode,
                         f"无 tkinter 环境导入 ui.theme.recolor 失败:\n{out.stderr}")
        # 先确认「导入」这一步本身走通了(而不是子进程后段崩溃被连带算作通过)
        self.assertIn("IMPORT_OK", out.stdout, f"子进程未执行到导入之后:\n{out.stderr}")
        # 确认真的是垫片路径（tkinter 在子进程里被 sys.modules 屏蔽）
        self.assertIn("TK_NAME <shim>", out.stdout)

    def test_button_white_text_is_preserved(self):
        """主/危险按钮的白色文字不被色表映射;非按钮的白字照常映射。

        正分支:`preserve_button_text=True`。修复前这条路径根本没被执行过
        (垫片让 isinstance 恒 False),只有真按钮才会触发。
        """
        out = _run_button_child()
        self.assertEqual(0, out.returncode, f"子进程执行失败:\n{out.stderr}")
        self.assertIn("IS_BUTTON True", out.stdout,
                      f"桩按钮未被识别为 tk.Button,正分支实际未执行:\n{out.stdout}")
        # 白字豁免:fg / activeforeground 都不允许被改写
        self.assertIn("BTN_FG <未改写>", out.stdout,
                      f"按钮白色 fg 被映射成了深色文字:\n{out.stdout}")
        self.assertIn("BTN_ACTIVE_FG <未改写>", out.stdout,
                      f"按钮白色 activeforeground 被改写:\n{out.stdout}")
        # 豁免只针对文字色:按钮背景照常重着色
        self.assertIn("BTN_BG #111111", out.stdout,
                      f"按钮背景未按色表改写(豁免范围过宽):\n{out.stdout}")
        # 对照:同样的白字出现在非按钮上时照常映射
        self.assertIn("PLAIN_FG #000000", out.stdout,
                      f"非按钮的白字也应照常映射:\n{out.stdout}")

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
