"""重复文件页：封装引擎既有 DuplicateTab。"""

import tkinter as tk


class DuplicateFilesPage(tk.Frame):
    def __init__(self, parent, core, log_fn, status_fn):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)
        self.tab = core.DuplicateTab(self, log_fn, status_fn)
        self.tab.parent.pack(fill=tk.BOTH, expand=True)
