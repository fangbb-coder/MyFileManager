"""主题切换后的递归重着色。

Tkinter 没有全局换肤能力，而页面实例必须保留（否则会丢失扫描结果），
因此用「旧主题色值 → 新主题色值」映射递归改写已存在的控件颜色。

无 tkinter 环境下 `tk` 退化为只提供占位类型的垫片，保证模块仍可导入，
`isinstance(widget, tk.Button)` 这类判断退化为 False。
"""

try:
    import tkinter as tk
except ImportError:
    # 无 tkinter（CI / Linux / 精简运行环境）时本模块仍必须可导入：
    # tk 只保留类型判断用的占位控件类，import 期不解引用任何真实 GUI 能力。
    class _TkShim:
        """无 tkinter 时的 `tk` 占位：只提供类型判断用的控件占位类。"""

        class Button:
            """`tk.Button` 的占位类型，真实控件永远不会是它的实例。"""

    tk = _TkShim()

_OPTIONS = (
    "bg", "fg",
    "background", "foreground",
    "activebackground", "activeforeground",
    "highlightbackground", "highlightcolor",
    "selectbackground", "selectforeground",
    "selectcolor",
    "insertbackground",
    "troughcolor",
    "fieldbackground",
    "disabledforeground",
    "readonlybackground",
)

# Treeview 常用 tag（cleaner.py 中写死，未被 item 引用时也需要重着色）
_KNOWN_TREE_TAGS = ("odd", "even", "group", "file")


def build_color_map(old_theme, new_theme):
    """把旧主题里出现的颜色值映射到新主题同名属性的值。"""
    mapping = {}
    for attr in dir(old_theme):
        if attr.startswith("_"):
            continue
        old_val = getattr(old_theme, attr)
        new_val = getattr(new_theme, attr, None)
        if isinstance(old_val, str) and isinstance(new_val, str) and old_val != new_val:
            mapping[old_val.lower()] = new_val
    return mapping


def _collect_tree_tags(tree, iid=""):
    found = set()
    try:
        for child in tree.get_children(iid):
            try:
                found.update(tree.item(child, "tags") or ())
            except Exception:
                pass
            found |= _collect_tree_tags(tree, child)
    except Exception:
        pass
    return found


def _recolor_treeview(widget, color_map):
    """重着色 ttk.Treeview 的 tag（斑马纹 / 分组行 / 文件行）。"""
    tags = set(_KNOWN_TREE_TAGS) | _collect_tree_tags(widget)
    for tag in tags:
        try:
            conf = widget.tag_configure(tag)
        except Exception:
            continue
        if not isinstance(conf, dict):
            continue
        updates = {}
        for opt in ("background", "foreground"):
            val = conf.get(opt)
            if isinstance(val, str):
                new_val = color_map.get(val.lower())
                if new_val:
                    updates[opt] = new_val
        if updates:
            try:
                widget.tag_configure(tag, **updates)
            except Exception:
                pass


def recolor_tree(widget, color_map, _depth=0):
    """递归重着色。单项失败静默跳过，保证不中断主题切换。"""
    if _depth > 60:
        return
    try:
        refresh = getattr(widget, "_wc_refresh", None)
        if callable(refresh):
            # 组件自带主题感知的刷新函数，由它按新 WC 重设颜色
            try:
                refresh()
            except Exception:
                pass
        else:
            # 先快照再统一修改：bg/background、fg/foreground 是同一选项的别名，
            # 若边改边读会把新值再映射一次（链式误改）。
            snapshot = {}
            for opt in _OPTIONS:
                try:
                    current = widget.cget(opt)
                except Exception:
                    continue
                if isinstance(current, str):
                    snapshot[opt] = current
            updates = {}
            for opt, current in snapshot.items():
                # 主按钮/危险按钮的白色文字不能随卡片背景映射，
                # 否则深色主题下会变成深色文字而失去对比度。
                preserve_button_text = (
                    isinstance(widget, tk.Button)
                    and opt in ("fg", "foreground", "activeforeground")
                    and current.lower() in ("#fff", "#ffffff", "white")
                )
                new_val = None if preserve_button_text else color_map.get(current.lower())
                if new_val:
                    updates[opt] = new_val
            if updates:
                try:
                    widget.configure(**updates)
                except Exception:
                    for opt, val in updates.items():
                        try:
                            widget.configure(**{opt: val})
                        except Exception:
                            pass
            try:
                if widget.winfo_class() == "Treeview":
                    _recolor_treeview(widget, color_map)
            except Exception:
                pass
        children = widget.winfo_children()
    except Exception:
        return
    for child in children:
        recolor_tree(child, color_map, _depth + 1)
