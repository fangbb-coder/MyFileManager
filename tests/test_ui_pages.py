"""ui/pages 页面层单元测试（T5）

用法: py tests/test_ui_pages.py

覆盖范围（不需要真实 cleaner，也不需要显示器）：
  1. ui/pages/_common.py —— 删除策略解析、目录配对校验、强确认、删除执行
  2. ui/pages/find_same.py —— 删除语义（单侧 / 两侧）、目录校验拦截、结果表清理
  3. ui/pages/overview.py、ui/pages/settings.py —— 文案从策略派生（不再写死承诺）

Tk 相关的用例在没有 Tk 的环境里自动跳过（打印 SKIP），不会让本文件失败。
页面实例化需要 Tk root，因此统一用模块级 `_tk_root()`：第一次成功创建后复用，
映射成 withdraw 的隐藏窗口，避免测试时弹窗。
"""

from __future__ import annotations

import os
import sys
import tempfile
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from ui.components import policy_text  # noqa: E402
from ui.pages import _common  # noqa: E402

PASS = 0
FAIL = 0
SKIP = 0
ERRORS = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        ERRORS.append(name)
        print(f"  [FAIL] {name} {detail}")


def skip(name, why=""):
    global SKIP
    SKIP += 1
    print(f"  [SKIP] {name} {why}")


_TK_ROOT = None
_TK_STATE = {"tried": False}


def tk_root():
    """返回一个隐藏的 Tk root；创建失败时返回 None（测试里跳过 UI 用例）。"""
    global _TK_ROOT
    if _TK_ROOT is not None:
        return _TK_ROOT
    if _TK_STATE["tried"]:
        return None
    _TK_STATE["tried"] = True
    try:
        import tkinter as tk
        _TK_ROOT = tk.Tk()
        _TK_ROOT.withdraw()
    except Exception:
        _TK_ROOT = None
    return _TK_ROOT


# ====================== 替身 core ======================


class FakeDeletePolicy:
    """模拟 cleaner.DeletePolicy 成员（带 .value、可哈希）。"""

    def __init__(self, value):
        self.value = value

    def __repr__(self):
        return f"DeletePolicy.{self.value}"


class FakeCoreModule:
    """模拟 cleaner.py 模块对象：只有页面层真正依赖的那几个名字。"""

    DeletePolicy = types.SimpleNamespace(
        RECYCLE=FakeDeletePolicy("recycle"),
        PURGE=FakeDeletePolicy("purge"),
    )
    DELETE_POLICY_DEFAULT = DeletePolicy.RECYCLE
    DELETE_POLICY_HINT = {
        DeletePolicy.RECYCLE: "删除默认移入回收站,可恢复",
        DeletePolicy.PURGE: "删除为永久删除,不可恢复",
    }
    APP_NAME = "文件管理大师"
    APP_VERSION = "1.0"

    def __init__(self, succeed=True):
        self.calls = []
        self.succeed = succeed
        # 与真 core 一致：DELETE_POLICY 是运行期开关，默认取 DELETE_POLICY_DEFAULT，
        # 切换后新建的 Cleaner 跟随（这里用实例属性模拟模块级全局）。
        self.DELETE_POLICY = self.DELETE_POLICY_DEFAULT

    def set_delete_policy(self, policy):
        """与 cleaner.set_delete_policy 同语义：只接受 recycle / purge，非法值抛错。"""
        value = getattr(policy, "value", policy)
        if value not in ("recycle", "purge"):
            raise ValueError(f"非法删除策略: {policy!r}")
        self.DELETE_POLICY = FakeDeletePolicy(value)
        return value

    def get_delete_policy(self):
        return self.DELETE_POLICY

    def delete_path(self, path, *, policy=None, is_dir=None, whitelist=None):
        self.calls.append((str(path), getattr(policy, "value", policy)))
        return self.succeed

    def ask_typed_confirmation(self, parent, title, prompt, expected):
        self.calls.append(("typed_confirm", expected))
        self.typed_answer = True
        return self.typed_answer


def fake_core(**kwargs):
    """返回一个可当 core 传给页面的对象（带 WC/human_size 等页面需要的东西）。

    这里不导入 cleaner（它的 import 期校验依赖 machine_profile，当前可能失败），
    只借用它导出的主题类，保证颜色属性与真实运行一致。
    """
    module = FakeCoreModule(**kwargs)
    module.WC = _theme_class()
    module._LightTheme = module.WC
    module.CURRENT_THEME = module.WC
    module.MACHINE_TARGET_IDS = []
    module._mp = types.SimpleNamespace(PROTECT_PREFIXES=["x"], DELETE_ALLOWLIST=["y"])
    module.human_size = lambda num: f"{num} B"
    module.list_drives = lambda: ["C"]
    module.get_disk_usage = lambda drive="C": {
        "total": 100, "free": 40, "used": 60, "percent": 60.0}
    module.is_admin = lambda: False
    module._SYSTEM_DRIVE = "C"
    return module


_WC_CACHE = {"cls": None}


def _theme_class():
    """取 cleaner 的主题类；取不到就用最小替身（保证测试不依赖 cleaner 可导入）。"""
    if _WC_CACHE["cls"] is not None:
        return _WC_CACHE["cls"]
    try:
        import cleaner  # noqa: F401
        _WC_CACHE["cls"] = cleaner.WC
    except Exception:
        colors = {
            "BG": "#F5F5F5", "CARD": "#FFFFFF", "CARD_ALT": "#FAFAFA",
            "GREEN": "#07C160", "GREEN_DARK": "#06AD56", "GREEN_LIGHT": "#E8F8EE",
            "BLUE": "#1A73E8", "RED": "#E64340", "RED_DARK": "#C9302C",
            "ORANGE": "#FA9D3B", "SUCCESS": "#07C160", "TEXT": "#191919",
            "TEXT2": "#5A5A5A", "TEXT3": "#8A8A8A", "BORDER": "#DCDCDC",
            "BORDER_LIGHT": "#EDEDED", "TAB_BG": "#F2F2F2", "SEL_BG": "#E0F5EA",
            "LOG_BG": "#FFFFFF", "LOG_FG": "#333333", "ENTRY_BG": "#FFFFFF",
            "TREE_HEAD": "#F2F2F2", "TREE_ODD": "#FFFFFF", "TREE_EVEN": "#FAFAFA",
            "PROGRESS_TROUGH": "#EDEDED",
        }
        _WC_CACHE["cls"] = types.SimpleNamespace(**colors)
    return _WC_CACHE["cls"]


# ====================== 1. _common：策略解析 ======================


def test_resolve_policy_from_default():
    print("\n[1.1] delete policy 从引擎默认值派生")
    core = FakeCoreModule()
    check("默认策略 = recycle",
          _common.resolve_delete_policy(core) == policy_text.RECYCLE,
          _common.resolve_delete_policy(core))


def test_resolve_policy_runtime_switch_wins():
    print("\n[1.2] 运行时开关 DELETE_POLICY 优先于默认值")
    core = FakeCoreModule()
    core.DELETE_POLICY = FakeDeletePolicy("purge")
    check("DELETE_POLICY=PURGE → permanent",
          _common.resolve_delete_policy(core) == policy_text.PERMANENT,
          _common.resolve_delete_policy(core))


def test_resolve_policy_page_policy_and_explicit():
    print("\n[1.3] 页面策略 / 显式策略的优先级")
    core = types.SimpleNamespace()  # 引擎什么策略都没提供
    check("无引擎常量时按页面策略（same=回收站）",
          _common.resolve_delete_policy(core, page="same") == policy_text.RECYCLE,
          _common.resolve_delete_policy(core, page="same"))
    check("显式 permanent 覆盖页面策略",
          _common.resolve_delete_policy(core, explicit="permanent", page="same")
          == policy_text.PERMANENT)


def test_describe_no_false_promise():
    print("\n[1.4] 文案不写死：回收站才说「可恢复」")
    recycle = _common.describe_delete_policy(
        FakeCoreModule(), explicit=policy_text.RECYCLE, short=True)
    permanent = _common.describe_delete_policy(
        FakeCoreModule(), explicit=policy_text.PERMANENT, short=True)
    check("回收站文案提到回收站", "回收站" in recycle, recycle)
    check("永久删除文案标注不可恢复", "不可恢复" in permanent, permanent)
    check("两句文案不相同", recycle != permanent)


# ====================== 2. _common：目录配对校验 ======================


def test_validate_dir_pair():
    print("\n[2.1] 目录配对校验（同一个 / 互相包含 / 不存在）")
    base = tempfile.mkdtemp()
    a = os.path.join(base, "a")
    b = os.path.join(base, "b")
    nested = os.path.join(a, "nested")
    os.makedirs(nested, exist_ok=True)
    os.makedirs(b, exist_ok=True)

    abs_a, abs_b, err = _common.validate_dir_pair(a, b)
    check("两个独立目录通过", err is None and abs_a and abs_b, err)

    _, _, err = _common.validate_dir_pair(a, a)
    check("同一个目录被拦下", err is not None and "同一个目录" in err, err)

    _, _, err = _common.validate_dir_pair(a, nested)
    check("A 包含 B 被拦下", err is not None and "互相包含" in err, err)

    _, _, err = _common.validate_dir_pair(nested, a)
    check("B 包含 A 也被拦下", err is not None and "互相包含" in err, err)

    _, _, err = _common.validate_dir_pair(os.path.join(base, "missing"), b)
    check("不存在的目录被拦下", err is not None and "不存在" in err, err)


# ====================== 3. _common：删除执行 ======================


def test_delete_paths_uses_engine_entry():
    print("\n[3.1] 删除统一走 core.delete_path，并按策略传枚举")
    core = FakeCoreModule()
    done, failed = _common.delete_paths(core, ["p1", "p2", "p1"])
    check("去重后两条都进结果", sorted(done) == ["p1", "p2"] and not failed, (done, failed))
    check("只调用引擎两次（已去重）", len(core.calls) == 2, core.calls)
    check("默认策略传 recycle", {c[1] for c in core.calls} == {"recycle"}, core.calls)

    core2 = FakeCoreModule()
    _common.delete_paths(core2, ["q1"], permanent=True)
    check("permanent=True 显式传 purge", core2.calls[-1][1] == "purge", core2.calls)


def test_delete_paths_reports_failures():
    print("\n[3.2] 引擎返回失败时如实计入失败列表")
    core = FakeCoreModule(succeed=False)
    done, failed = _common.delete_paths(core, ["x1", "x2"])
    check("失败全部计入", not done and sorted(failed) == ["x1", "x2"], (done, failed))


def test_delete_paths_fallback_without_engine():
    print("\n[3.3] 引擎没有 delete_path 时的降级路径（真实文件）")
    base = tempfile.mkdtemp()
    files = []
    for name in ("f1.txt", "f2.txt"):
        path = os.path.join(base, name)
        Path(path).write_text("x", encoding="utf-8")
        files.append(path)
    core = types.SimpleNamespace()  # 什么都没有
    done, failed = _common.delete_paths(core, files, permanent=True)
    check("降级后两个文件都被删掉",
          len(done) == 2 and not failed and not any(os.path.exists(p) for p in files),
          (done, failed))


def test_typed_confirm_uses_core():
    print("\n[3.4] 强确认优先用 core.ask_typed_confirmation")
    core = FakeCoreModule()
    result = _common.typed_confirm(core, None, "t", "p", "DELETE")
    check("调用的是 core 实现", ("typed_confirm", "DELETE") in core.calls, core.calls)
    check("返回 True", result is True)
    check("关键词是 DELETE", _common.DESTRUCTIVE_KEYWORD == "DELETE")


def test_policy_choice_available():
    print("\n[3.5] 设置页开关只在引擎提供策略接口时出现")
    bare = types.SimpleNamespace()  # 旧引擎：连默认策略都没有
    check("既无 DELETE_POLICY 也无 set_delete_policy 时不可切换",
          _common.policy_choice_available(bare) is False)

    core = FakeCoreModule()   # 与真 core 一致：DELETE_POLICY + set_delete_policy 都在
    check("有 DELETE_POLICY 时可切换", _common.policy_choice_available(core) is True)

    check("set_engine_policy 调用 set_delete_policy 并改到引擎",
          _common.set_engine_policy(core, "permanent") is True
          and core.DELETE_POLICY.value == "purge", core.DELETE_POLICY)
    check("切换后 resolve 跟着变",
          _common.resolve_delete_policy(core) == policy_text.PERMANENT,
          _common.resolve_delete_policy(core))

    legacy = types.SimpleNamespace(DELETE_POLICY_DEFAULT="recycle")
    check("只有默认值的旧引擎不能切换", _common.policy_choice_available(legacy) is False)
    check("旧引擎 set_engine_policy 返回 False",
          _common.set_engine_policy(legacy, "purge") is False)


# ====================== 4. 页面：Tk 实例化 ======================


def _make_page(cls, core, *args):
    root = tk_root()
    if root is None:
        return None, None
    frame = cls(root, core, *args)
    root.update_idletasks()
    return frame, root


def test_overview_hint_derived():
    print("\n[4.1] 概览页提示从策略派生（不再写死「默认可恢复」）")
    if tk_root() is None:
        skip("[4.1] 概览页实例化", "无 Tk 环境")
        return
    from ui.pages.overview import OverviewPage

    core = fake_core()
    page, _root = _make_page(OverviewPage, core, lambda: None, lambda *a: None)
    text = page.hint.cget("text")
    check("概览提示含回收站说法", "回收站" in text, text)

    # 运行期开关（DELETE_POLICY）优先于默认值：切到永久删除后文案必须跟着变
    core.set_delete_policy("purge")
    text2 = OverviewPage._delete_notice(page)
    check("删除方式切到永久删除后文案跟着变",
          "无法恢复" in text2 and "可从回收站恢复" not in text2, text2)
    core.set_delete_policy("recycle")
    # 注意：「无法恢复」也出现在「可在清空回收站前...」这句里，不能拿它当否定判据，
    # 这里直接和切换前的原文比对。
    check("切回回收站后文案恢复原文",
          OverviewPage._delete_notice(page) == text,
          OverviewPage._delete_notice(page))
    page.destroy()


def test_settings_delete_mode_derived():
    print("\n[4.2] 设置页「删除方式」：有策略开关时给下拉框，切换即改引擎")
    if tk_root() is None:
        skip("[4.2] 设置页实例化", "无 Tk 环境")
        return
    from ui.pages.settings import POLICY_CHOICES, SettingsPage

    # a) 真 core 形态（有 DELETE_POLICY + set_delete_policy）→ 出现可选下拉框
    core = fake_core()
    page, _root = _make_page(SettingsPage, core, lambda: None)
    check("有策略接口时显示下拉框", hasattr(page, "policy_var"))
    check("下拉框默认选中回收站",
          page.policy_var.get() == POLICY_CHOICES[0][1], page.policy_var.get())
    page._on_policy_change(POLICY_CHOICES[1][1])          # 用户选「永久删除」
    check("切换后调用引擎 set_delete_policy",
          core.DELETE_POLICY.value == "purge", core.DELETE_POLICY)
    check("切换后说明文字跟着变成不可恢复",
          "无法恢复" in page.policy_hint.cget("text"), page.policy_hint.cget("text"))
    page._on_policy_change(POLICY_CHOICES[0][1])          # 再切回回收站
    check("切回回收站后引擎同步",
          core.DELETE_POLICY.value == "recycle", core.DELETE_POLICY)
    page.destroy()

    # b) 旧引擎形态（只有 DELETE_POLICY_DEFAULT）→ 不摆空开关，如实说明
    legacy = types.SimpleNamespace(
        WC=_theme_class(), _LightTheme=_theme_class(), CURRENT_THEME=_theme_class(),
        _mp=types.SimpleNamespace(PROTECT_PREFIXES=[], DELETE_ALLOWLIST=[]),
        MACHINE_TARGET_IDS=[], APP_NAME="文件管理大师", APP_VERSION="1.0",
        is_admin=lambda: False, DELETE_POLICY_DEFAULT="recycle",
    )
    old_page, _root2 = _make_page(SettingsPage, legacy, lambda: None)
    check("旧引擎不显示下拉框", not hasattr(old_page, "policy_var"))
    check("旧引擎说明里点明待接线",
          "引擎提供删除策略开关" in old_page.policy_hint.cget("text"),
          old_page.policy_hint.cget("text"))
    old_page.destroy()


def _fake_pair(tag):
    """造一对「真实存在」的临时文件，让结果表行在删除后能正确失效。"""
    base = tempfile.mkdtemp()
    path_a = os.path.join(base, f"{tag}_a.txt")
    path_b = os.path.join(base, f"{tag}_b.txt")
    for path in (path_a, path_b):
        Path(path).write_text(tag, encoding="utf-8")
    return path_a, path_b


def test_find_same_delete_semantics():
    print("\n[4.3] 相同文件页：单侧删除只删一侧，两侧删除要强确认")
    if tk_root() is None:
        skip("[4.3] 相同文件页实例化", "无 Tk 环境")
        return
    from ui.pages.find_same import FindSamePage

    core = fake_core()
    logs = []
    page, _root = _make_page(
        FindSamePage, core, lambda msg, level="info": logs.append((level, msg)),
        lambda *a: None)

    check("主入口是「删除 A 侧选中」", "A 侧" in page.delete_a_btn.cget("text"))
    check("主入口是「删除 B 侧选中」", "B 侧" in page.delete_b_btn.cget("text"))
    check("次要入口是「删除此组两侧」", "两侧" in page.delete_pair_btn.cget("text"))

    # 预置两行结果（真实临时文件），选中第一行，只删 A 侧
    page.results = [_fake_pair("a1"), _fake_pair("a2")]
    page._render_results()
    page.tree.selection_set(page.tree.get_children()[0])

    import tkinter.messagebox as messagebox
    originals = {name: getattr(messagebox, name) for name in
                 ("askyesno", "showinfo", "showwarning", "showerror")}
    try:
        for name in originals:
            setattr(messagebox, name, lambda *a, **k: True)
        page._on_delete_side(0)
        deleted = [call for call in core.calls if str(call[0]).endswith(".txt")]
        check("单侧删除只提交 A 侧那一条", len(deleted) == 1, deleted)
        check("单侧删除传回收站策略（不是 PURGE）",
              deleted and deleted[0][1] == "recycle", deleted)
        check("单侧删除后该行从结果表消失", len(page.results) == 1, page.results)

        core.calls.clear()
        page.tree.selection_set(page.tree.get_children()[0])
        page._on_delete_both()
        paths = [call for call in core.calls if str(call[0]).endswith(".txt")]
        check("两侧删除提交两侧路径", len(paths) == 2, paths)
        check("两侧删除显式走永久删除",
              all(call[1] == "purge" for call in paths), paths)
        check("两侧删除调用了强确认", ("typed_confirm", "DELETE") in core.calls, core.calls)
    finally:
        for name, fn in originals.items():
            setattr(messagebox, name, fn)

    # 目录校验拦截：同一个目录不该启动比对
    logs.clear()
    page.dir_a_var.set(r"C:\Windows")
    page.dir_b_var.set(r"C:\Windows")
    page._on_start()
    check("相同目录在 _on_start 被拦下",
          any("同一个目录" in msg for _level, msg in logs), logs)
    check("被拦下时没有进入 busy", page.busy is False)
    page.destroy()


def test_find_same_typed_confirm_cancel():
    print("\n[4.4] 两侧删除：强确认取消时不删任何东西")
    if tk_root() is None:
        skip("[4.4] 强确认取消", "无 Tk 环境")
        return
    from ui.pages.find_same import FindSamePage

    core = fake_core()
    page, _root = _make_page(
        FindSamePage, core, lambda *a: None, lambda *a: None)
    page.results = [(r"C:\fake\a1.txt", r"C:\fake\b1.txt")]
    page._render_results()
    page.tree.selection_set(page.tree.get_children()[0])

    import tkinter.messagebox as messagebox
    original = messagebox.askyesno
    try:
        messagebox.askyesno = lambda *a, **k: True   # 第一道确认放行
        core.ask_typed_confirmation = lambda *a, **k: False  # 第二道强确认取消
        page._on_delete_both()
        deleted = [call for call in core.calls if call[0].endswith(".txt")]
        check("强确认取消后没有删除调用", deleted == [], deleted)
        check("结果表保留原行", len(page.results) == 1, page.results)
    finally:
        messagebox.askyesno = original
    page.destroy()


def main():
    print("=" * 60)
    print("ui/pages 页面层测试")
    print("=" * 60)

    test_resolve_policy_from_default()
    test_resolve_policy_runtime_switch_wins()
    test_resolve_policy_page_policy_and_explicit()
    test_describe_no_false_promise()
    test_validate_dir_pair()
    test_delete_paths_uses_engine_entry()
    test_delete_paths_reports_failures()
    test_delete_paths_fallback_without_engine()
    test_typed_confirm_uses_core()
    test_policy_choice_available()
    test_overview_hint_derived()
    test_settings_delete_mode_derived()
    test_find_same_delete_semantics()
    test_find_same_typed_confirm_cancel()

    print("\n" + "=" * 60)
    print(f"通过 {PASS} / 失败 {FAIL} / 跳过 {SKIP}")
    if ERRORS:
        print("失败项：")
        for name in ERRORS:
            print(f"  - {name}")
    print("=" * 60)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())