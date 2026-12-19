"""卡片组件：白底 + 1px 描边 + 统一内边距（Tkinter 无真圆角）。"""

import tkinter as tk

from ui.theme import tokens


class Card(tk.Frame):
    def __init__(self, parent, core, padding=tokens.MD, **kwargs):
        WC = core.WC
        super().__init__(parent, bg=WC.CARD, highlightthickness=1,
                         highlightbackground=WC.BORDER_LIGHT, bd=0, **kwargs)
        self.body = tk.Frame(self, bg=WC.CARD)
        self.body.pack(fill=tk.BOTH, expand=True, padx=padding, pady=padding)


class MetricCard(Card):
    """指标卡：标题 + 大号数值 + 说明。"""

    def __init__(self, parent, core, title, value="—", caption="", accent=None, **kwargs):
        super().__init__(parent, core, padding=tokens.MD, **kwargs)
        WC = core.WC
        self.title_lbl = tk.Label(
            self.body, text=title, font=tokens.FONT_SMALL,
            bg=WC.CARD, fg=WC.TEXT2, anchor="w",
        )
        self.title_lbl.pack(fill=tk.X)

        self.value_lbl = tk.Label(
            self.body, text=value, font=tokens.FONT_METRIC,
            bg=WC.CARD, fg=accent or WC.TEXT, anchor="w",
        )
        self.value_lbl.pack(fill=tk.X, pady=(tokens.XS, 0))

        self.caption_lbl = tk.Label(
            self.body, text=caption, font=tokens.FONT_SMALL,
            bg=WC.CARD, fg=WC.TEXT3, anchor="w",
        )
        self.caption_lbl.pack(fill=tk.X)

    def set(self, value=None, caption=None, color=None):
        if value is not None:
            self.value_lbl.config(text=value)
        if caption is not None:
            self.caption_lbl.config(text=caption)
        if color is not None:
            self.value_lbl.config(fg=color)


class HintLabel(tk.Label):
    """说明文字：灰色小字，随宽度自动换行，避免长文被截断。"""

    def __init__(self, parent, core, text, **kwargs):
        WC = core.WC
        kwargs.setdefault("font", tokens.FONT_SMALL)
        kwargs.setdefault("bg", WC.BG)
        kwargs.setdefault("fg", WC.TEXT3)
        kwargs.setdefault("anchor", "w")
        kwargs.setdefault("justify", tk.LEFT)
        kwargs.setdefault("wraplength", 760)
        super().__init__(parent, text=text, **kwargs)
        self.bind("<Configure>", self._on_resize)

    def _on_resize(self, event):
        width = max(200, event.width - 4)
        try:
            current = int(float(self.cget("wraplength")))
        except (TypeError, ValueError):
            current = 0
        if current != width:
            self.configure(wraplength=width)


class SectionTitle(tk.Frame):
    """分区标题：左标题 + 右侧可选操作区。"""

    def __init__(self, parent, core, text, **kwargs):
        WC = core.WC
        super().__init__(parent, bg=WC.BG, **kwargs)
        tk.Label(
            self, text=text, font=tokens.FONT_SECTION,
            bg=WC.BG, fg=WC.TEXT, anchor="w",
        ).pack(side=tk.LEFT)
        self.actions = tk.Frame(self, bg=WC.BG)
        self.actions.pack(side=tk.RIGHT)
