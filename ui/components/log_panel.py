"""日志抽屉：默认收起，展开后固定 6 行，支持级别过滤与清空。"""

import tkinter as tk
from datetime import datetime
from tkinter import scrolledtext

from ui.components.buttons import make_button
from ui.theme import tokens


class LogDrawer(tk.Frame):
    def __init__(self, parent, core, expanded=False):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)
        self.core = core
        self.expanded = False

        head = tk.Frame(self, bg=WC.BG)
        head.pack(fill=tk.X)

        self.toggle_btn = make_button(
            head, core, "日志  ▾", self.toggle, kind="ghost",
            font=tokens.FONT_SMALL, padx=tokens.SM, pady=2,
        )
        self.toggle_btn.pack(side=tk.LEFT)

        self.levels = {
            "info": tk.IntVar(value=1),
            "ok": tk.IntVar(value=1),
            "warn": tk.IntVar(value=1),
            "err": tk.IntVar(value=1),
        }
        filter_row = tk.Frame(head, bg=WC.BG)
        filter_row.pack(side=tk.LEFT, padx=(tokens.MD, 0))
        self.filter_row = filter_row
        for label, key, color in (
            ("信息", "info", WC.TEXT2),
            ("成功", "ok", WC.SUCCESS),
            ("警告", "warn", WC.ORANGE),
            ("错误", "err", WC.RED),
        ):
            tk.Checkbutton(
                filter_row, text=label, variable=self.levels[key],
                bg=WC.BG, fg=color, activebackground=WC.BG,
                activeforeground=color, selectcolor=WC.CARD,
                font=tokens.FONT_SMALL, relief="flat", bd=0,
                highlightthickness=0,
            ).pack(side=tk.LEFT, padx=2)

        make_button(
            head, core, "清空", self.clear, kind="ghost",
            font=tokens.FONT_SMALL, padx=tokens.SM, pady=2,
        ).pack(side=tk.RIGHT)

        self.container = tk.Frame(self, bg=WC.CARD, highlightthickness=1,
                                  highlightbackground=WC.BORDER_LIGHT)
        self.text = scrolledtext.ScrolledText(
            self.container, bg=WC.LOG_BG, fg=WC.LOG_FG,
            font=tokens.FONT_LOG, relief="flat", bd=0,
            insertbackground=WC.LOG_FG, height=6, wrap=tk.WORD,
            highlightthickness=0,
        )
        self.text.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)
        self.text.config(state=tk.DISABLED)

        if expanded:
            self.toggle()

    def toggle(self):
        self.expanded = not self.expanded
        if self.expanded:
            self.container.pack(fill=tk.X, pady=(tokens.XS, 0))
            self.toggle_btn.config(text="日志  ▴")
        else:
            self.container.pack_forget()
            self.toggle_btn.config(text="日志  ▾")

    def log(self, message, level="info"):
        if not self.expanded:
            return
        var = self.levels.get(level)
        if var is not None and not var.get():
            return
        prefix = {"info": "  ", "ok": "[OK] ", "warn": "[!] ", "err": "[X] "}.get(level, "  ")
        stamp = datetime.now().strftime("%H:%M:%S")
        self.text.config(state=tk.NORMAL)
        self.text.insert(tk.END, f"[{stamp}] {prefix}{message}\n")
        self.text.see(tk.END)
        self.text.config(state=tk.DISABLED)

    def clear(self):
        self.text.config(state=tk.NORMAL)
        self.text.delete("1.0", tk.END)
        self.text.config(state=tk.DISABLED)
