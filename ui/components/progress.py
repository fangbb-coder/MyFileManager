"""任务进度条：进度 + 百分比 + 阶段文案。"""

import tkinter as tk
from tkinter import ttk

from ui.theme import tokens


class TaskProgress(tk.Frame):
    def __init__(self, parent, core):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)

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
        # 文字状态由 MainWindow 左侧状态栏统一显示，这里只展示进度和百分比。
        if percent is None:
            return
        pct = max(0, min(100, int(round(percent * 100))))
        self.bar["value"] = pct
        self.pct_lbl.config(text=f"{pct:>3d}%")
