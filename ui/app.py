"""应用骨架：侧边栏 + 页头 + 页面栈 + 日志抽屉 + 状态栏。

业务逻辑全部来自传入的 core 模块（即 cleaner.py 自身），本文件只负责布局与交互。
"""

import json
import logging
import os
import tkinter as tk
from pathlib import Path

from ui.components.header import Header
from ui.components.log_panel import LogDrawer
from ui.components.progress import TaskProgress
from ui.components.sidebar import Sidebar
from ui.pages.duplicate_files import DuplicateFilesPage
from ui.pages.find_same import FindSamePage
from ui.pages.folder_size import FolderSizePage
from ui.pages.folder_sync import FolderSyncPage
from ui.pages.junk_files import JunkFilesPage
from ui.pages.large_files import LargeFilesPage
from ui.pages.overview import OverviewPage
from ui.pages.settings import SettingsPage
from ui.theme import tokens
from ui.theme.recolor import build_color_map, recolor_tree
from ui.theme.styles import apply_ttk_styles

NAV_ITEMS = [
    ("overview", "概览"),
    ("junk", "垃圾清理"),
    ("large", "大文件"),
    ("folder", "文件夹大小"),
    ("duplicate", "重复文件"),
    ("sync", "文件夹同步"),
    ("same", "相同文件比对"),
    ("settings", "设置"),
]

PAGE_META = {
    "overview": ("概览", "磁盘容量与使用情况"),
    "junk": ("垃圾清理", "按类别扫描可清理项，勾选后清理"),
    "large": ("大文件", "按体积与类型筛选大文件"),
    "folder": ("文件夹大小", "查看目录占用排行"),
    "duplicate": ("重复文件", "三级哈希校验重复内容"),
    "sync": ("文件夹同步", "单向 / 双向同步两个文件夹"),
    "same": ("相同文件比对", "按内容查找两个文件夹中的相同文件"),
    "settings": ("设置", "外观、权限与保护规则"),
}


def _config_path():
    return Path(os.environ.get("APPDATA", str(Path.home()))) / "GreenCleaner" / "config.json"


class MainWindow:
    def __init__(self, core):
        self.core = core
        self._load_theme()

        self.root = tk.Tk()
        self.root.title(f"{core.APP_NAME} V{core.APP_VERSION}")
        self.root.geometry("1180x800")
        self.root.minsize(1040, 700)
        self.root.configure(bg=core.WC.BG)

        self.root.columnconfigure(0, weight=0)
        self.root.columnconfigure(1, weight=1)
        self.root.rowconfigure(0, weight=1)

        self.pages = {}
        self.current_key = None

        self._build_shell()
        self._bind_keys()
        self.show_page("overview")

    # ---------- 构建 ----------

    def _build_shell(self):
        core = self.core
        WC = core.WC

        try:
            core.make_styled_styles()
        except Exception:
            pass
        apply_ttk_styles(core)

        self.sidebar = Sidebar(self.root, core, NAV_ITEMS, self.show_page)
        self.sidebar.grid(row=0, column=0, sticky="nsew")

        main = tk.Frame(self.root, bg=WC.BG)
        main.grid(row=0, column=1, sticky="nsew")
        main.columnconfigure(0, weight=1)

        # 行序:0=保守模式横幅(最顶) / 1=页头 / 2=内容(伸缩) / 3=底部状态
        next_row = 0
        if getattr(core, "profile_conservative", lambda: False)():
            # 保护档案缺失时必须置顶常驻:不提示就等于让用户以为还能正常清理。
            # 诊断信息(含校验报错的条目编号)一并显示,不能只剩「未加载」一句。
            # 「档案缺失」和「档案校验失败」要区分:后者直接给诊断首行,
            # 完整诊断(每个出错条目)写日志,用户据此去改 machine_profile.py。
            note = "本机保护档案未加载"
            diagnostic = ""
            try:
                note = str(core.profile_note() or note).strip()
                diagnostic = str(core.profile_diagnostic() or "").strip()
            except Exception:
                pass
            if diagnostic:
                logging.getLogger("cleaner").error("保护档案校验诊断:\n%s", diagnostic)
            text = (f"⚠ {note}:已进入保守模式,所有删除都会被拒绝,"
                    "高级系统操作已禁用。详见日志")
            if diagnostic:
                text += "\n诊断: " + diagnostic.splitlines()[0][:160]
            banner = tk.Label(
                main, text=text, justify="left",
                bg=WC.CARD, fg=WC.RED, font=tokens.FONT_SMALL, anchor="w",
                padx=tokens.MD, pady=tokens.XS,
            )
            banner.grid(row=0, column=0, sticky="ew", padx=tokens.XL,
                        pady=(tokens.SM, 0))
            next_row = 1

        # 页面容器吃掉剩余高度(无横幅时就是第 1 行);
        # 有横幅时内容整体下移一行,权重跟着挪过去
        main.rowconfigure(1, weight=1)
        if next_row:
            main.rowconfigure(1, weight=0)
            main.rowconfigure(next_row + 1, weight=1)

        self.header = Header(main, core, *PAGE_META["overview"])
        self.header.grid(row=next_row, column=0, sticky="ew",
                         padx=(tokens.XL, tokens.XL), pady=(tokens.LG, tokens.SM))

        self.content = tk.Frame(main, bg=WC.BG)
        self.content.grid(row=next_row + 1, column=0, sticky="nsew",
                          padx=tokens.XL, pady=(0, tokens.MD))
        self.content.columnconfigure(0, weight=1)
        self.content.rowconfigure(0, weight=1)

        bottom = tk.Frame(main, bg=WC.BG)
        bottom.grid(row=next_row + 2, column=0, sticky="ew", padx=tokens.XL,
                    pady=(0, tokens.MD))
        bottom.columnconfigure(0, weight=1)

        self.log_drawer = LogDrawer(bottom, core, expanded=False)
        self.log_drawer.grid(row=0, column=0, sticky="ew")

        status = tk.Frame(bottom, bg=WC.BG)
        status.grid(row=1, column=0, sticky="ew", pady=(tokens.XS, 0))

        self.status_lbl = tk.Label(
            status, text="就绪", font=tokens.FONT_SMALL,
            bg=WC.BG, fg=WC.TEXT2, anchor="w",
        )
        self.status_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.progress = TaskProgress(status, core)
        self.progress.pack(side=tk.RIGHT)

    def _bind_keys(self):
        for index, (key, _label) in enumerate(NAV_ITEMS, start=1):
            self.root.bind(f"<Control-Key-{index}>", lambda _e, k=key: self.show_page(k))
        self.root.bind("<F5>", lambda _e: self.refresh_current())

    # ---------- 页面 ----------

    def _ensure_page(self, key):
        if key in self.pages:
            return self.pages[key]

        core = self.core
        if key == "overview":
            page = OverviewPage(self.content, core, self.start_scan, self.set_status)
        elif key == "junk":
            page = JunkFilesPage(self.content, core, self.log, self.set_status)
        elif key == "large":
            page = LargeFilesPage(self.content, core, self.log, self.set_status)
        elif key == "folder":
            page = FolderSizePage(self.content, core, self.log, self.set_status)
        elif key == "duplicate":
            page = DuplicateFilesPage(self.content, core, self.log, self.set_status)
        elif key == "sync":
            page = FolderSyncPage(self.content, core, self.log, self.set_status)
        elif key == "same":
            page = FindSamePage(self.content, core, self.log, self.set_status)
        else:
            page = SettingsPage(self.content, core, self.toggle_theme)

        page.grid(row=0, column=0, sticky="nsew")
        self.pages[key] = page
        return page

    def show_page(self, key):
        page = self._ensure_page(key)
        page.tkraise()
        self.current_key = key
        self.sidebar.set_active(key)
        title, subtitle = PAGE_META.get(key, (key, ""))
        self.header.set_text(title, subtitle)
        if key == "overview":
            try:
                page.refresh()
            except Exception:
                pass

    def refresh_current(self):
        page = self.pages.get(self.current_key)
        if hasattr(page, "refresh"):
            try:
                page.refresh()
            except Exception:
                pass

    def start_scan(self):
        page = self._ensure_page("junk")
        self.show_page("junk")
        self.root.after(60, page.start_scan)

    # ---------- 回调 ----------

    def log(self, message, level="info"):
        try:
            self.log_drawer.log(message, level)
        except Exception:
            pass

    def set_status(self, message, percent=None):
        try:
            self.status_lbl.config(text=message or "就绪")
            self.progress.set(message, percent)
        except Exception:
            pass

    # ---------- 主题 ----------

    def _load_theme(self):
        try:
            path = _config_path()
            if not path.exists():
                return
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("theme") == "dark":
                self.core.apply_theme(self.core._DarkTheme)
        except Exception:
            pass

    def _save_theme(self, name):
        try:
            path = _config_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            # 读-改-写:config.json 里还存着 delete_mode 等其它设置,不能整体覆盖
            data = {}
            if path.exists():
                try:
                    loaded = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        data = loaded
                except Exception:
                    data = {}
            data["theme"] = name
            path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass

    def toggle_theme(self):
        old_theme = self.core.CURRENT_THEME
        self.core.apply_theme()
        new_theme = self.core.CURRENT_THEME
        mapping = build_color_map(old_theme, new_theme)

        try:
            self.core.make_styled_styles()
        except Exception:
            pass
        apply_ttk_styles(self.core)

        recolor_tree(self.root, mapping)

        try:
            WC = self.core.WC
            self.root.configure(bg=WC.BG)
            self.sidebar.set_active(self.current_key)
            self.status_lbl.configure(bg=WC.BG, fg=WC.TEXT2)
            # 浅色 CARD 与 LOG_BG 同为 #FFFFFF，纯色值映射无法区分，这里显式修正
            self.log_drawer.text.configure(
                bg=WC.LOG_BG, fg=WC.LOG_FG, insertbackground=WC.LOG_FG,
            )
            self.log_drawer.container.configure(highlightbackground=WC.BORDER_LIGHT)
        except Exception:
            pass

        is_dark = new_theme is self.core._DarkTheme
        self._save_theme("dark" if is_dark else "light")
        self.set_status("已切换为深色主题" if is_dark else "已切换为浅色主题")

    def run(self):
        self.root.mainloop()
