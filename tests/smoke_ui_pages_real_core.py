"""八页冒烟（真 core）：用真正的 cleaner 模块把每个页面实例化一遍。

用法: py tests/smoke_ui_pages_real_core.py

为什么单独放一个脚本（而不是并进 test_ui_pages.py）：
  tests/test_ui_pages.py 用的是替身 core，保证在 cleaner 因环境问题不可导入时
  也能跑；这个脚本反过来 —— 它就是要验证「真 core + 真主题 + 真页面」能一起起来。
  任何一页构造失败都会打印 traceback 并以非零码退出。

检查项：
  1. 八个页面都能构造出来（不创建额外窗口，只用隐藏 root）
  2. 设置页在真 core（有 DELETE_POLICY + set_delete_policy）下出现「回收站 / 永久删除」下拉框
  3. 切换删除方式后：cleaner.DELETE_POLICY 立刻变，概览/设置文案立刻跟着变
  4. 相同文件页：单侧删除传 RECYCLE、两侧删除传 PURGE（只在 UI 层断策略，不真删文件）
  5. 冒烟结束后把删除方式还原成进入时的值
"""

from __future__ import annotations

import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

PASS = 0
FAIL = 0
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


def build_pages(root, core):
    """按 ui/app.py 的方式构造八个页面，返回 {key: page}。"""
    from ui.pages.duplicate_files import DuplicateFilesPage
    from ui.pages.find_same import FindSamePage
    from ui.pages.folder_size import FolderSizePage
    from ui.pages.folder_sync import FolderSyncPage
    from ui.pages.junk_files import JunkFilesPage
    from ui.pages.large_files import LargeFilesPage
    from ui.pages.overview import OverviewPage
    from ui.pages.settings import SettingsPage

    log = lambda message, level="info": None
    status = lambda message=None, percent=None: None

    factories = {
        "overview": lambda: OverviewPage(root, core, lambda: None, status),
        "junk": lambda: JunkFilesPage(root, core, log, status),
        "large": lambda: LargeFilesPage(root, core, log, status),
        "folder": lambda: FolderSizePage(root, core, log, status),
        "duplicate": lambda: DuplicateFilesPage(root, core, log, status),
        "sync": lambda: FolderSyncPage(root, core, log, status),
        "same": lambda: FindSamePage(root, core, log, status),
        "settings": lambda: SettingsPage(root, core, lambda: None),
    }

    pages = {}
    for key, factory in factories.items():
        try:
            page = factory()
            root.update_idletasks()
            pages[key] = page
            check(f"页面构造：{key}", True)
        except Exception:
            check(f"页面构造：{key}", False)
            traceback.print_exc()
    return pages


def main():
    import tkinter as tk

    import cleaner
    from ui.theme.styles import apply_ttk_styles

    print("=" * 60)
    print("真 core 八页冒烟")
    print("=" * 60)

    previous_policy = getattr(cleaner, "DELETE_POLICY", None)
    print(f"cleaner: targets={len(cleaner.CLEAN_TARGETS)} "
          f"policy={previous_policy}")

    root = tk.Tk()
    root.withdraw()
    try:
        cleaner.make_styled_styles()
    except Exception:
        traceback.print_exc()
    apply_ttk_styles(cleaner)

    pages = build_pages(root, cleaner)

    # ---- 设置页：删除方式下拉框（真 core 应该出现了）----
    settings = pages.get("settings")
    if settings is not None:
        print("\n[设置页 · 删除方式]")
        check("真 core 下出现删除方式下拉框", hasattr(settings, "policy_var"))
        if hasattr(settings, "policy_var"):
            from ui.pages.settings import POLICY_CHOICES
            check("下拉框默认值来自引擎（回收站）",
                  settings.policy_var.get() == POLICY_CHOICES[0][1],
                  settings.policy_var.get())

            overview = pages.get("overview")
            hint_before = overview.hint.cget("text") if overview else ""

            settings._on_policy_change(POLICY_CHOICES[1][1])   # 选「永久删除」
            root.update_idletasks()
            check("切换后 cleaner.DELETE_POLICY 变成 PURGE",
                  getattr(cleaner.DELETE_POLICY, "value", cleaner.DELETE_POLICY) == "purge",
                  cleaner.DELETE_POLICY)
            if overview is not None:
                overview.refresh()
                hint_after = overview.hint.cget("text")
                check("概览文案跟着变成不可恢复",
                      hint_after != hint_before and "无法恢复" in hint_after, hint_after)

            settings._on_policy_change(POLICY_CHOICES[0][1])   # 切回回收站
            root.update_idletasks()
            check("切回后 cleaner.DELETE_POLICY 回到 RECYCLE",
                  getattr(cleaner.DELETE_POLICY, "value", cleaner.DELETE_POLICY) == "recycle",
                  cleaner.DELETE_POLICY)
            if overview is not None:
                overview.refresh()
                hint_back = overview.hint.cget("text")
                check("概览文案跟着恢复",
                      hint_back == hint_before, hint_back)

    # ---- 相同文件页：策略走向（UI 层断言，不真删）----
    same = pages.get("same")
    if same is not None:
        print("\n[相同文件页 · 删除语义]")
        captured = []

        class _Recorder:
            """接管页面里的 delete_paths，只记录策略，不碰磁盘。"""

            def __init__(self):
                self.orig = None

        import ui.pages.find_same as fs_module
        recorder = _Recorder()
        recorder.orig = fs_module.delete_paths

        def fake_delete_paths(core, paths, policy=None, permanent=False):
            captured.append({"paths": list(paths), "policy": policy, "permanent": permanent})
            return list(paths), []

        fs_module.delete_paths = fake_delete_paths
        try:
            from tkinter import messagebox
            orig_askyesno = messagebox.askyesno
            messagebox.askyesno = lambda *a, **k: True
            original_typed = getattr(cleaner, "ask_typed_confirmation", None)
            cleaner.ask_typed_confirmation = lambda *a, **k: True
            try:
                same.results = [(r"C:\smoke\a1.txt", r"C:\smoke\b1.txt")]
                same._render_results()
                same.tree.selection_set(same.tree.get_children()[0])
                same._on_delete_side(0)
                check("单侧删除走 RECYCLE（不是 PURGE）",
                      captured and captured[-1]["policy"] == "recycle"
                      and captured[-1]["permanent"] is False, captured[-1:])

                # 上面那一行已被视为删除，结果表清空；再放一行验证两侧删除
                same.results = [(r"C:\smoke\a2.txt", r"C:\smoke\b2.txt")]
                same._render_results()
                same.tree.selection_set(same.tree.get_children()[0])
                same._on_delete_both()
                check("两侧删除走 PURGE",
                      captured and captured[-1]["permanent"] is True, captured[-1:])
                check("两侧删除提交的两侧路径都在",
                      captured and len(captured[-1]["paths"]) == 2, captured[-1:])
            finally:
                messagebox.askyesno = orig_askyesno
                if original_typed is not None:
                    cleaner.ask_typed_confirmation = original_typed
        finally:
            fs_module.delete_paths = recorder.orig

    # 还原进入时的删除方式，别把冒烟的副作用留给用户
    if previous_policy is not None:
        try:
            cleaner.set_delete_policy(previous_policy)
        except Exception:
            traceback.print_exc()

    for page in pages.values():
        try:
            page.destroy()
        except Exception:
            pass
    try:
        root.destroy()
    except Exception:
        pass

    print("\n" + "=" * 60)
    print(f"通过 {PASS} / 失败 {FAIL}")
    if ERRORS:
        for name in ERRORS:
            print(f"  - {name}")
    print("=" * 60)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())