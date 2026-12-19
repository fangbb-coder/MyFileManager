"""表单输入控件：统一 1px 描边、焦点主色与内边距。"""

import tkinter as tk

from ui.theme import tokens


def make_entry(parent, core, textvariable=None, **kwargs):
    """返回符合设计规范的输入框：白底、1px BORDER 描边，聚焦时主色描边。"""
    WC = core.WC
    return tk.Entry(
        parent,
        textvariable=textvariable,
        font=kwargs.pop("font", tokens.FONT_BODY),
        bg=WC.ENTRY_BG,
        fg=WC.TEXT,
        insertbackground=WC.TEXT,
        selectbackground=WC.SEL_BG,
        selectforeground=WC.TEXT,
        relief="flat",
        bd=0,
        highlightthickness=1,
        highlightbackground=WC.BORDER,
        highlightcolor=WC.GREEN,
        **kwargs,
    )
