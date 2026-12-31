"""概览页：真实磁盘容量、使用率与主扫描入口。"""

import tkinter as tk
from tkinter import ttk

from ui.components.buttons import make_button
from ui.components.cards import Card, HintLabel, MetricCard, SectionTitle
from ui.pages._common import describe_delete_policy
from ui.theme import tokens

# 概览页自己没有删除动作：policy_text.PAGE_POLICY 里没有 "overview" 键，
# 传一个未登记的页面键会让它退回引擎默认策略（DELETE_POLICY_DEFAULT），
# 而不是踩到 review/只读那一档。
_PAGE_KEY = "overview"


class OverviewPage(tk.Frame):
    def __init__(self, parent, core, on_start_scan, status_fn=None):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)
        self.core = core
        self.status_fn = status_fn

        metrics = tk.Frame(self, bg=WC.BG)
        metrics.pack(fill=tk.X)
        for index in range(3):
            metrics.columnconfigure(index, weight=1, uniform="metric")

        self.card_free = MetricCard(metrics, core, "系统盘可用", "—", "")
        self.card_used = MetricCard(metrics, core, "系统盘已用", "—", "")
        self.card_percent = MetricCard(metrics, core, "使用率", "—", "")
        for col, card in enumerate((self.card_free, self.card_used, self.card_percent)):
            card.grid(row=0, column=col, sticky="nsew",
                      padx=(0 if col == 0 else tokens.MD, 0))

        title = SectionTitle(self, core, "磁盘")
        title.pack(fill=tk.X, pady=(tokens.LG, tokens.SM))
        make_button(
            title.actions, core, "扫描垃圾文件", on_start_scan,
            kind="primary", padx=tokens.MD, pady=4,
        ).pack(side=tk.RIGHT)
        make_button(
            title.actions, core, "刷新", self.refresh,
            kind="secondary", padx=tokens.MD, pady=4,
        ).pack(side=tk.RIGHT, padx=(0, tokens.SM))

        self.disk_card = Card(self, core, padding=tokens.SM)
        self.rows_host = tk.Frame(self.disk_card.body, bg=WC.CARD)
        self.rows_host.pack(fill=tk.BOTH, expand=True)

        # P0-1：这句以前写死「删除默认移入回收站，可恢复」，与垃圾清理主链路
        # 的实际行为不符。现在由 policy_text 按真实策略生成，策略一变跟着变。
        self.hint = HintLabel(self, core, self._delete_notice())
        self.hint.pack(side=tk.BOTTOM, fill=tk.X, pady=(tokens.SM, 0))

        self.disk_card.pack(fill=tk.BOTH, expand=True)

        self.refresh()

    def _delete_notice(self):
        """概览没有自己的删除动作，用引擎默认策略说明（来自 policy_text）。"""
        return f"清理前请确认勾选项；{describe_delete_policy(self.core, page=_PAGE_KEY)}"

    def _sync_delete_hint(self):
        """删除策略可能在设置页被改过，回到概览时刷新这句提示。"""
        try:
            text = self._delete_notice()
            if self.hint.cget("text") != text:
                self.hint.config(text=text)
        except Exception:
            pass

    def _drives(self):
        """枚举可用盘符(复用引擎层实现,排除光驱与不存在的盘符)。"""
        try:
            found = self.core.list_drives()
        except Exception:
            found = []
        return found or [self.core._SYSTEM_DRIVE]

    def refresh(self):
        WC = self.core.WC
        self._sync_delete_hint()
        for child in self.rows_host.winfo_children():
            child.destroy()

        system_letter = self.core._SYSTEM_DRIVE
        system = self.core.get_disk_usage(system_letter)
        total = system.get("total", 0)
        free = system.get("free", 0)
        used = system.get("used", 0)
        percent = system.get("percent", 0)

        if total:
            self.card_free.set(self.core.human_size(free), f"系统盘 {system_letter}:", WC.SUCCESS)
            self.card_used.set(self.core.human_size(used), f"共 {self.core.human_size(total)}", WC.TEXT)
            color = WC.RED if percent >= 90 else (WC.ORANGE if percent >= 75 else WC.GREEN)
            self.card_percent.set(f"{percent:.1f}%", "已用比例", color)
        else:
            for card in (self.card_free, self.card_used, self.card_percent):
                card.set("不可用", "无法读取系统盘信息", WC.TEXT3)

        header = tk.Frame(self.rows_host, bg=WC.CARD)
        header.pack(fill=tk.X, padx=tokens.SM, pady=(tokens.XS, tokens.SM))
        for text, width in (("驱动器", 10), ("已用 / 总量", 26), ("使用率", 10)):
            tk.Label(header, text=text, font=tokens.FONT_SMALL, width=width,
                     bg=WC.CARD, fg=WC.TEXT3, anchor="w").pack(side=tk.LEFT)
        tk.Label(header, text="", bg=WC.CARD).pack(side=tk.LEFT, fill=tk.X, expand=True)

        for letter in self._drives():
            info = self.core.get_disk_usage(letter)
            row = tk.Frame(self.rows_host, bg=WC.CARD)
            row.pack(fill=tk.X, padx=tokens.SM, pady=3)

            tk.Label(row, text=f"{letter}:", font=tokens.FONT_BODY, width=10,
                     bg=WC.CARD, fg=WC.TEXT, anchor="w").pack(side=tk.LEFT)

            text = "不可用"
            if info.get("total"):
                text = f"{self.core.human_size(info['used'])} / {self.core.human_size(info['total'])}"
            tk.Label(row, text=text, font=tokens.FONT_SMALL, width=26,
                     bg=WC.CARD, fg=WC.TEXT2, anchor="w").pack(side=tk.LEFT)

            pct = info.get("percent", 0) if info.get("total") else 0
            tk.Label(row, text=f"{pct:.0f}%", font=tokens.FONT_SMALL, width=10,
                     bg=WC.CARD, fg=WC.TEXT2, anchor="w").pack(side=tk.LEFT)

            bar = ttk.Progressbar(row, maximum=100, value=pct, mode="determinate",
                                  style="WC.Horizontal.TProgressbar")
            bar.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, tokens.SM))
