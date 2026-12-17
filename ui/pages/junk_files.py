"""垃圾清理页：封装引擎既有 CleanerTab，不重写扫描/清理逻辑。"""

import tkinter as tk


class JunkFilesPage(tk.Frame):
    def __init__(self, parent, core, log_fn, status_fn):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)
        self.tab = core.CleanerTab(self, log_fn, status_fn)
        self.tab.parent.pack(fill=tk.BOTH, expand=True)

    def start_scan(self):
        """供概览页调用；扫描中重复点击由引擎自身 busy 标记拦截。"""
        self.tab._on_scan()
