"""页头：标题 / 副标题 / 右侧操作区。"""

import tkinter as tk

from ui.theme import tokens


class Header(tk.Frame):
    def __init__(self, parent, core, title, subtitle=""):
        WC = core.WC
        super().__init__(parent, bg=WC.BG, height=tokens.HEADER_HEIGHT)
        self.pack_propagate(False)

        left = tk.Frame(self, bg=WC.BG)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, tokens.LG))

        self.title_lbl = tk.Label(
            left, text=title, font=tokens.FONT_PAGE,
            bg=WC.BG, fg=WC.TEXT, anchor="w",
        )
        self.title_lbl.pack(fill=tk.X, pady=(tokens.SM, 0))

        self.subtitle_lbl = tk.Label(
            left, text=subtitle, font=tokens.FONT_SMALL,
            bg=WC.BG, fg=WC.TEXT2, anchor="w",
        )
        self.subtitle_lbl.pack(fill=tk.X)

        self.actions = tk.Frame(self, bg=WC.BG)
        self.actions.pack(side=tk.RIGHT, pady=tokens.SM)

    def set_text(self, title, subtitle=""):
        self.title_lbl.config(text=title)
        self.subtitle_lbl.config(text=subtitle)
