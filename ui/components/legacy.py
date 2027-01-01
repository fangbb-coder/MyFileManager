"""ui.components.legacy —— 旧版 Tk 组件与对话框

从 cleaner.py 搬迁:ttk 样式、下拉框、输入框、按钮、卡片、强确认弹窗、
回收站体积估算。新页面(overview/settings 等)不走这些函数,
但四个页面实装(垃圾清理/大文件/文件夹大小/重复文件)仍依赖它们。

无 tkinter 环境下 `TK_AVAILABLE=False`,`tk` 退化为只提供状态常量的占位对象,
`Card` 退化为调用即报错的占位类 —— 与拆分前一致。
"""

import os
from pathlib import Path

from engine.fs_ops import _SYSTEM_DRIVE, normalize_drive
from ui.theme import palette

TK_AVAILABLE = True
try:
    import tkinter as tk
    from tkinter import ttk, messagebox, scrolledtext, filedialog
except ImportError:   # pragma: no cover - 无 tkinter 环境(gate 测试覆盖)
    TK_AVAILABLE = False
    tk = ttk = messagebox = scrolledtext = filedialog = None


# ====================== 微信风格 UI 组件 ======================

TK_AVAILABLE = True
try:
    import tkinter as tk
    from tkinter import ttk, messagebox, scrolledtext, filedialog
except ImportError:
    # 无 tkinter(CI / Linux / 精简运行环境)时引擎仍必须可导入:
    # tk/ttk 等名字保留为 None,只在 GUI 方法体内被引用,import 期不会解引用。
    TK_AVAILABLE = False

    class _TkConstantShim:
        """无 tkinter 时的 `tk` 占位:只提供控件状态常量。

        GUI 方法里 `tk.NORMAL` 这类常量在 import 时不求值,但单测会在
        无 tkinter 环境直接调用 `_clean_done` 等方法,因此这里补常量;
        真正构造 widget(tk.Frame / tk.Tk ...)会抛带说明的 RuntimeError。
        """

        NORMAL = "normal"
        DISABLED = "disabled"
        ACTIVE = "active"
        LEFT = "left"
        RIGHT = "right"
        TOP = "top"
        BOTTOM = "bottom"
        BOTH = "both"
        X = "x"
        Y = "y"
        HORIZONTAL = "horizontal"
        VERTICAL = "vertical"
        WORD = "word"
        END = "end"
        W = "w"
        E = "e"
        N = "n"
        S = "s"

        def __getattr__(self, name):
            raise RuntimeError(
                f"当前环境没有 tkinter,无法使用 tk.{name}(仅引擎模式可用)"
            )

    tk = _TkConstantShim()
    ttk = scrolledtext = filedialog = None

    class _MessageBoxShim:
        """无 tkinter 时的对话框桩:调用即报错,单测可用 mock.patch 替换。"""

        @staticmethod
        def _unavailable(*_args, **_kwargs):
            raise RuntimeError("当前环境没有 tkinter,对话框不可用")

        showinfo = showerror = showwarning = _unavailable
        askyesno = askokcancel = askquestion = askretrycancel = _unavailable

    messagebox = _MessageBoxShim()


def make_styled_styles():
    """配置 ttk 样式为微信风格。"""
    if not TK_AVAILABLE:
        return
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass

    # Treeview(列表)
    style.configure(
        "palette.WC.Treeview",
        background=palette.WC.CARD,
        fieldbackground=palette.WC.CARD,
        foreground=palette.WC.TEXT,
        rowheight=28,
        font=("Microsoft YaHei UI", 10),
        borderwidth=0,
    )
    style.configure(
        "palette.WC.Treeview.Heading",
        background=palette.WC.TAB_BG,
        foreground=palette.WC.TEXT,
        font=("Microsoft YaHei UI", 10, "bold"),
        relief="flat",
        borderwidth=0,
        padding=(8, 6),
    )
    style.map(
        "palette.WC.Treeview",
        background=[("selected", palette.WC.SEL_BG)],
        foreground=[("selected", palette.WC.TEXT)],
    )
    style.map(
        "palette.WC.Treeview.Heading",
        background=[("active", palette.WC.BORDER)],
    )

    # Notebook(tabs) - 用普通 ttk.Notebook 但锁死 padding,不让选中变小
    style.configure(
        "palette.WC.TNotebook",
        background=palette.WC.BG,
        borderwidth=0,
        tabposition="n",
    )
    style.configure(
        "palette.WC.TNotebook.Tab",
        background=palette.WC.BG,
        foreground=palette.WC.TEXT2,
        font=("Microsoft YaHei UI", 11),
        padding=(24, 12),
        borderwidth=0,
        focuscolor=palette.WC.BG,
    )
    # 强制 selected/active 时所有属性都跟未选中一致(关键!)
    style.map(
        "palette.WC.TNotebook.Tab",
        background=[("selected", palette.WC.BG), ("active", palette.WC.BG), ("!selected", palette.WC.BG)],
        foreground=[("selected", palette.WC.GREEN), ("active", palette.WC.TEXT2), ("!selected", palette.WC.TEXT2)],
        padding=[("selected", (24, 12)), ("active", (24, 12)), ("!selected", (24, 12))],
        font=[("selected", ("Microsoft YaHei UI", 11)),
              ("active", ("Microsoft YaHei UI", 11)),
              ("!selected", ("Microsoft YaHei UI", 11))],
    )

    # Progressbar
    style.configure(
        "palette.WC.Horizontal.TProgressbar",
        troughcolor=palette.WC.BORDER_LIGHT,
        background=palette.WC.GREEN,
        borderwidth=0,
        thickness=6,
    )

    # Combobox
    style.configure(
        "palette.WC.TCombobox",
        fieldbackground=palette.WC.ENTRY_BG,
        background=palette.WC.CARD,
        foreground=palette.WC.TEXT,
        arrowcolor=palette.WC.TEXT2,
        bordercolor=palette.WC.BORDER,
        lightcolor=palette.WC.CARD,
        darkcolor=palette.WC.CARD,
        borderwidth=1,
        relief="flat",
        padding=(8, 5),
    )
    style.map(
        "palette.WC.TCombobox",
        fieldbackground=[("readonly", palette.WC.ENTRY_BG)],
        selectbackground=[("readonly", palette.WC.ENTRY_BG)],
        selectforeground=[("readonly", palette.WC.TEXT)],
        bordercolor=[("focus", palette.WC.GREEN)],
    )




def wechat_optionmenu(parent, variable, values, width=8, **kw):
    """微信风格下拉选择(用 tk.OptionMenu,比 ttk.Combobox 稳)。"""
    if variable.get() not in values:
        if values:
            variable.set(values[0])
    om = tk.OptionMenu(
        parent, variable, *values,
    )
    om.config(
        bg=palette.WC.CARD, fg=palette.WC.TEXT,
        activebackground=palette.WC.GREEN_LIGHT, activeforeground=palette.WC.TEXT,
        highlightthickness=1, highlightbackground=palette.WC.BORDER, highlightcolor=palette.WC.GREEN,
        relief="flat", bd=0,
        font=("Microsoft YaHei UI", 10),
        indicatoron=False,  # 去掉右侧默认的下拉箭头
        width=width,
        padx=6, pady=4,
        cursor="hand2",
    )
    om["menu"].config(
        bg=palette.WC.CARD, fg=palette.WC.TEXT,
        activebackground=palette.WC.GREEN_LIGHT, activeforeground=palette.WC.TEXT,
        font=("Microsoft YaHei UI", 10),
        relief="flat", bd=0,
    )

    def _refresh_theme():
        """主题切换后按新 palette.WC 重设配色(含下拉菜单本身)。"""
        try:
            om.config(
                bg=palette.WC.CARD, fg=palette.WC.TEXT,
                activebackground=palette.WC.GREEN_LIGHT, activeforeground=palette.WC.TEXT,
                highlightbackground=palette.WC.BORDER, highlightcolor=palette.WC.GREEN,
            )
            om["menu"].config(
                bg=palette.WC.CARD, fg=palette.WC.TEXT,
                activebackground=palette.WC.GREEN_LIGHT, activeforeground=palette.WC.TEXT,
            )
        except Exception:
            pass

    om._wc_refresh = _refresh_theme
    return om


def flat_entry(parent, textvariable=None, font=None, **kw):
    """统一输入框样式:1px 浅色边框 + 焦点主色描边。"""
    return tk.Entry(
        parent,
        textvariable=textvariable,
        font=font or ("Microsoft YaHei UI", 10),
        bg=palette.WC.ENTRY_BG, fg=palette.WC.TEXT,
        insertbackground=palette.WC.TEXT,
        selectbackground=palette.WC.SEL_BG, selectforeground=palette.WC.TEXT,
        relief="flat", bd=0,
        highlightthickness=1,
        highlightbackground=palette.WC.BORDER,
        highlightcolor=palette.WC.GREEN,
        **kw,
    )

if TK_AVAILABLE:
    class Card(tk.Frame):
        """微信风格卡片:白底 + 浅边框 + 内边距。
        tkinter 不支持真圆角,用浅色 Frame 包一层模拟。
        """
        def __init__(self, parent, padding=14, **kw):
            super().__init__(
                parent,
                bg=palette.WC.BORDER_LIGHT,
                **kw
            )
            self.inner = tk.Frame(self, bg=palette.WC.CARD)
            self.inner.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)
            # 内边距用一个空 Frame 实现
            self.pad_frame = tk.Frame(self.inner, bg=palette.WC.CARD)
            self.pad_frame.pack(fill=tk.BOTH, expand=True, padx=padding, pady=padding)

        def add(self, widget_class, **kw):
            """添加一个子 widget 到 padding frame。"""
            return widget_class(self.pad_frame, **kw)
else:  # pragma: no cover - 无 tkinter 环境
    class Card:  # type: ignore[no-redef]
        """无 tkinter 时的占位类:保证 `cleaner.Card` 这个名字仍然存在。"""

        def __init__(self, *_args, **_kwargs):
            raise RuntimeError("当前环境没有 tkinter,GUI 组件不可用")


def _button_palette(kind):
    """按当前主题返回 (bg, fg, active_bg, hover_bg)。"""
    return {
        "primary": (palette.WC.GREEN, "#FFFFFF", palette.WC.GREEN_DARK, palette.WC.GREEN_DARK),
        "danger": (palette.WC.RED, "#FFFFFF", palette.WC.RED_DARK, palette.WC.RED_DARK),
        "default": (palette.WC.CARD, palette.WC.TEXT, palette.WC.BORDER, palette.WC.GREEN_LIGHT),
        "ghost": (palette.WC.BG, palette.WC.TEXT, palette.WC.BORDER_LIGHT, palette.WC.GREEN_LIGHT),
    }.get(kind, (palette.WC.GREEN, "#FFFFFF", palette.WC.GREEN_DARK, palette.WC.GREEN_DARK))


def wechat_button(parent, text, command, kind="primary", **kw):
    """微信风按钮:主操作主色 / 危险红色 / 次要白底描边 / 幽灵按钮。"""
    bg, fg, active_bg, _hover_bg = _button_palette(kind)
    font = kw.pop("font", ("Microsoft YaHei UI", 10, "bold" if kind in ("primary", "danger") else "normal"))
    padx = kw.pop("padx", 16)
    pady = kw.pop("pady", 7)
    border = palette.WC.BORDER if kind == "default" else None

    btn = tk.Button(
        parent, text=text, command=command,
        bg=bg, fg=fg, activebackground=active_bg, activeforeground=fg,
        disabledforeground=palette.WC.TEXT3,
        font=font, relief="flat", bd=0,
        highlightthickness=1 if border else 0,
        highlightbackground=border or bg,
        highlightcolor=border or bg,
        padx=padx, pady=pady,
        cursor="hand2",
        **kw
    )

    def _paint(hover=False):
        b, f, ab, hb = _button_palette(kind)
        border_color = palette.WC.BORDER if kind == "default" else b
        try:
            btn.configure(
                bg=hb if hover else b,
                fg=f,
                activebackground=ab,
                activeforeground=f,
                highlightbackground=border_color,
                highlightcolor=border_color,
            )
        except Exception:
            pass

    btn.bind("<Enter>", lambda _e: _paint(True))
    btn.bind("<Leave>", lambda _e: _paint(False))
    return btn


def ask_typed_confirmation(parent, title: str, prompt: str, expected: str) -> bool:
    """要求用户在 Toplevel 输入框中敲入 expected 字符串才返回 True。

    用于高危操作的「强确认」(比 messagebox.askyesno 更严格):
    - 默认焦点在 Entry
    - 回车即确认
    - 取消按钮 / 关闭窗口 → False

    测试友好:把对话框构造与 modal 等待拆开 — _build_confirm_dialog 单独可测。
    """
    if not TK_AVAILABLE:
        return False
    state = _build_confirm_dialog(parent, title, prompt, expected)
    if state is None:
        return False
    dlg = state["dlg"]
    parent.wait_window(dlg)
    return state["result"]["ok"]


def _build_confirm_dialog(parent, title: str, prompt: str, expected: str):
    """构造强确认对话框,返回包含 dlg/entry/on_ok/on_cancel/result 的 state dict。

    不调 wait_window,便于单元测试(测试只需要 entry.get() 验证 on_ok 逻辑)。
    返回 None 表示 TK 不可用。
    """
    if not TK_AVAILABLE:
        return None
    dlg = tk.Toplevel(parent)
    dlg.title(title)
    dlg.geometry("520x260")
    dlg.configure(bg=palette.WC.BG)
    dlg.transient(parent.winfo_toplevel())
    dlg.grab_set()
    result = {"ok": False}

    def _on_ok():
        if entry.get().strip() == expected:
            result["ok"] = True
            dlg.destroy()
        else:
            err_lbl.config(text=f"输入不正确,请重新输入(应为 {expected!r})", fg=palette.WC.RED)

    def _on_cancel():
        result["ok"] = False
        dlg.destroy()

    tk.Label(
        dlg, text=title, font=("Microsoft YaHei UI", 13, "bold"),
        bg=palette.WC.BG, fg=palette.WC.TEXT,
    ).pack(anchor=tk.W, padx=16, pady=(14, 4))
    tk.Label(
        dlg, text=prompt, font=("Microsoft YaHei UI", 10),
        bg=palette.WC.BG, fg=palette.WC.TEXT2, justify=tk.LEFT, wraplength=480,
    ).pack(anchor=tk.W, padx=16, pady=(0, 8))

    entry_frame = tk.Frame(dlg, bg=palette.WC.BG)
    entry_frame.pack(fill=tk.X, padx=16, pady=(0, 4))
    tk.Label(entry_frame, text="输入:", font=("Microsoft YaHei UI", 10),
             bg=palette.WC.BG, fg=palette.WC.TEXT).pack(side=tk.LEFT, padx=(0, 6))
    entry = flat_entry(entry_frame, font=("Consolas", 11))
    entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)

    err_lbl = tk.Label(dlg, text="", font=("Microsoft YaHei UI", 9),
                       bg=palette.WC.BG, fg=palette.WC.RED)
    err_lbl.pack(anchor=tk.W, padx=16, pady=(0, 4))

    btn_row = tk.Frame(dlg, bg=palette.WC.BG)
    btn_row.pack(fill=tk.X, padx=16, pady=(6, 14))
    wechat_button(btn_row, "取消", _on_cancel, kind="default").pack(side=tk.RIGHT, padx=(8, 0))
    wechat_button(btn_row, "确认执行", _on_ok, kind="danger").pack(side=tk.RIGHT)

    entry.focus_set()
    dlg.bind("<Return>", lambda _e: _on_ok())
    dlg.bind("<Escape>", lambda _e: _on_cancel())
    dlg.protocol("WM_DELETE_WINDOW", _on_cancel)

    return {"dlg": dlg, "entry": entry, "on_ok": _on_ok,
            "on_cancel": _on_cancel, "result": result}


# 清空回收站前的确认弹窗最长等待时间(秒)。
# 后台清理线程要同步等主线程把弹窗做完;没有上限的话,一旦 after() 回调
# 因为窗口销毁/模态嵌套而没跑到,后台线程就会永久 wait,界面永久 busy。
_RB_CONFIRM_TIMEOUT = 300.0


def get_recycle_bin_size(drive: str = None) -> int:
    """估算回收站当前占用字节数。失败返回 0。"""
    try:
        letter = normalize_drive(drive) if drive else _SYSTEM_DRIVE
        rb = Path(f"{letter}:\\") / "$Recycle.Bin"
        if not rb.exists():
            return 0
        total = 0
        for root, dirs, files in os.walk(rb):
            for f in files:
                try:
                    total += (Path(root) / f).stat().st_size
                except (PermissionError, OSError):
                    continue
        return total
    except Exception:
        return 0


# ====================== 主窗口:4 个 Tab ======================
