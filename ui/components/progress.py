"""任务进度条：进度 + 百分比 + 阶段文案。"""

import tkinter as tk
from tkinter import ttk

from ui.theme import tokens


class TaskProgress(tk.Frame):
    def __init__(self, parent, core):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)

        self.stage_lbl = tk.Label(
            self, text="就绪", font=tokens.FONT_SMALL,
            bg=WC.BG, fg=WC.TEXT2, anchor="w",
        )
        self.stage_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.pct_lbl = tk.Label(
            self, text="  0%  ", font=(tokens.FONT_MONO[0], 10, "bold"),
            bg=WC.BG, fg=WC.TEXT2, width=7, anchor="e",
        )
        self.pct_lbl.pack(side=tk.RIGHT, padx=(tokens.SM, 0))

        self.bar = ttk.Progressbar(
            self, maximum=100, value=0, mode="determinate",
            style="WC.Horizontal.TProgressbar", length=220,
        )
        self.bar.pack(side=tk.RIGHT)

    def set(self, message=None, percent=None):
        WC = None
        if message is not None:
            self.stage_lbl.config(text=message or "就绪")
        if percent is None:
            return
        pct = max(0, min(100, int(round(percent * 100))))
        self.bar["value"] = pct
        self.pct_lbl.config(text=f"{pct:>3d}%")
        if pct >= 100:
            self.stage_lbl.config(text="完成")
