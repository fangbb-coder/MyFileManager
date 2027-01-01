"""ttk 控件样式：在 ui.components.legacy.make_styled_styles() 的基础上补充现代化外观。

所有颜色在调用时从 core.WC 读取，保证主题切换后重新执行即可生效。
"""


def apply_ttk_styles(core):
    """配置 ttk 样式。失败不抛异常，避免影响主界面启动。"""
    try:
        from tkinter import ttk
    except Exception:
        return

    WC = core.WC
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass

    try:
        style.configure(
            "WC.Treeview",
            background=WC.CARD,
            fieldbackground=WC.CARD,
            foreground=WC.TEXT,
            rowheight=28,
            font=("Microsoft YaHei UI", 10),
            borderwidth=0,
        )
        style.configure(
            "WC.Treeview.Heading",
            background=WC.TREE_HEAD,
            foreground=WC.TEXT2,
            font=("Microsoft YaHei UI", 10, "bold"),
            relief="flat",
            borderwidth=0,
            padding=(8, 8),
        )
        style.map(
            "WC.Treeview",
            background=[("selected", WC.SEL_BG)],
            foreground=[("selected", WC.TEXT)],
        )
        style.map(
            "WC.Treeview.Heading",
            background=[("active", WC.BORDER_LIGHT)],
        )
        style.configure(
            "WC.Horizontal.TProgressbar",
            troughcolor=WC.BORDER_LIGHT,
            background=WC.GREEN,
            borderwidth=0,
            thickness=6,
        )
        style.configure(
            "WC.TCombobox",
            fieldbackground=WC.ENTRY_BG,
            background=WC.CARD,
            foreground=WC.TEXT,
            arrowcolor=WC.TEXT2,
            bordercolor=WC.BORDER,
            lightcolor=WC.CARD,
            darkcolor=WC.CARD,
            borderwidth=1,
            relief="flat",
            padding=(8, 5),
        )
        style.map(
            "WC.TCombobox",
            fieldbackground=[("readonly", WC.ENTRY_BG)],
            selectbackground=[("readonly", WC.ENTRY_BG)],
            selectforeground=[("readonly", WC.TEXT)],
            bordercolor=[("focus", WC.GREEN)],
        )
    except Exception:
        pass
