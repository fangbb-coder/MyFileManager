"""按钮组件：统一尺寸、配色与悬停反馈。

配色在每次交互时从 core.WC 动态读取，保证主题切换后悬停/离开不会闪回旧色。
"""

import tkinter as tk

from ui.theme import tokens


def _palette(core, kind):
    """返回 (bg, fg, active_bg, border)。"""
    WC = core.WC
    return {
        "primary": (WC.GREEN, "#FFFFFF", WC.GREEN_DARK, None),
        "secondary": (WC.CARD, WC.TEXT, WC.GREEN_LIGHT, WC.BORDER),
        "ghost": (WC.BG, WC.TEXT2, WC.GREEN_LIGHT, None),
        "danger": (WC.RED, "#FFFFFF", WC.RED_DARK, None),
    }.get(kind, (WC.GREEN, "#FFFFFF", WC.GREEN_DARK, None))


def make_button(parent, core, text, command, kind="primary", **kwargs):
    """返回 tk.Button。

    kind: primary / secondary / ghost / danger
    """
    bg, fg, active_bg, border = _palette(core, kind)

    font = kwargs.pop("font", tokens.FONT_BODY)
    padx = kwargs.pop("padx", tokens.LG)
    pady = kwargs.pop("pady", 6)

    btn = tk.Button(
        parent,
        text=text,
        command=command,
        bg=bg,
        fg=fg,
        activebackground=active_bg,
        activeforeground=fg,
        font=font,
        relief="flat",
        bd=0,
        padx=padx,
        pady=pady,
        cursor="hand2",
        highlightthickness=1 if border else 0,
        highlightbackground=border or bg,
        **kwargs,
    )

    def _apply(hover=False):
        new_bg, new_fg, new_active_bg, new_border = _palette(core, kind)
        try:
            btn.configure(
                bg=new_active_bg if hover else new_bg,
                fg=new_fg,
                activebackground=new_active_bg,
                activeforeground=new_fg,
                highlightbackground=new_border or new_bg,
            )
        except Exception:
            pass

    def _enter(_event):
        _apply(hover=True)

    def _leave(_event):
        _apply(hover=False)

    # 供 recolor_tree 在主题切换时调用，避免白色文字被通用映射误改
    btn._wc_refresh = _apply

    btn.bind("<Enter>", _enter)
    btn.bind("<Leave>", _leave)
    return btn
