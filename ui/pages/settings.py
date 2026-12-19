"""设置页：主题、权限、保护规则与配置位置。"""

import os
import tkinter as tk
from pathlib import Path

from ui.components.buttons import make_button
from ui.components.cards import Card, HintLabel, SectionTitle
from ui.theme import tokens


class SettingsPage(tk.Frame):
    def __init__(self, parent, core, on_theme_change):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)
        self.core = core
        self.on_theme_change = on_theme_change

        # 顶部两列：左列外观 + 运行状态，右列安全与保护；底部通栏放配置与日志。
        top = tk.Frame(self, bg=WC.BG)
        top.pack(fill=tk.X)
        top.columnconfigure(0, weight=1, uniform="settings")
        top.columnconfigure(1, weight=1, uniform="settings")

        left = tk.Frame(top, bg=WC.BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, tokens.MD))
        right = tk.Frame(top, bg=WC.BG)
        right.grid(row=0, column=1, sticky="nsew", padx=(tokens.MD, 0))

        # ---- 外观 ----
        SectionTitle(left, core, "外观").pack(fill=tk.X)
        card = Card(left, core)
        card.pack(fill=tk.X, pady=(tokens.SM, tokens.MD))

        row = tk.Frame(card.body, bg=WC.CARD)
        row.pack(fill=tk.X)
        tk.Label(row, text="主题", font=tokens.FONT_BODY,
                 bg=WC.CARD, fg=WC.TEXT, width=10, anchor="w").pack(side=tk.LEFT)
        self.theme_lbl = tk.Label(
            row, text="浅色", font=tokens.FONT_SMALL,
            bg=WC.CARD, fg=WC.TEXT2, anchor="w",
        )
        self.theme_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)
        make_button(row, core, "切换", self._switch_theme,
                    kind="secondary", padx=tokens.MD, pady=4).pack(side=tk.RIGHT)
        self._sync_theme_label()

        # ---- 运行状态 ----
        SectionTitle(left, core, "运行状态").pack(fill=tk.X)
        info_card = Card(left, core)
        info_card.pack(fill=tk.X, pady=(tokens.SM, 0))

        admin = core.is_admin()
        self._info_row(
            info_card.body, "权限",
            "管理员（可执行高级系统操作）" if admin else "普通权限（高级系统操作需提权）",
            WC.SUCCESS if admin else WC.ORANGE,
        )
        self._info_row(info_card.body, "版本", f"{core.APP_NAME} V{core.APP_VERSION}", WC.TEXT)
        if not admin:
            HintLabel(
                info_card.body, self.core,
                "提示：普通权限已可清理全部用户级缓存；如需清理 WinSxS 组件存储、"
                "关闭休眠、删除卷影副本等系统级项目，请右键 exe 选择「以管理员身份运行」。",
                bg=WC.CARD,
            ).pack(fill=tk.X, pady=(tokens.XS, 0))

        # ---- 安全与保护 ----
        SectionTitle(right, core, "安全与保护").pack(fill=tk.X)
        safe_card = Card(right, core)
        safe_card.pack(fill=tk.X, pady=(tokens.SM, 0))

        prefix_count = len(getattr(core._mp, "PROTECT_PREFIXES", []) or [])
        allow_count = len(getattr(core._mp, "DELETE_ALLOWLIST", []) or [])
        machine_count = len(getattr(core, "MACHINE_TARGET_IDS", []) or [])

        self._info_row(safe_card.body, "保护路径", f"{prefix_count} 条前缀", WC.TEXT)
        self._info_row(safe_card.body, "精确豁免", f"{allow_count} 条", WC.TEXT)
        self._info_row(safe_card.body, "本机优化项", f"{machine_count} 个", WC.TEXT)
        self._info_row(safe_card.body, "删除方式", "优先移入回收站（可恢复）", WC.TEXT)

        # ---- 配置与日志 ----
        SectionTitle(self, core, "配置与日志").pack(fill=tk.X, pady=(tokens.LG, 0))
        path_card = Card(self, core)
        path_card.pack(fill=tk.X, pady=(tokens.SM, 0))

        config_dir = Path(os.environ.get("APPDATA", str(Path.home()))) / "GreenCleaner"
        path_row = tk.Frame(path_card.body, bg=WC.CARD)
        path_row.pack(fill=tk.X)
        tk.Label(path_row, text="目录", font=tokens.FONT_BODY,
                 bg=WC.CARD, fg=WC.TEXT, width=10, anchor="w").pack(side=tk.LEFT)
        HintLabel(path_row, self.core, str(config_dir), bg=WC.CARD, fg=WC.TEXT2).pack(
            side=tk.LEFT, fill=tk.X, expand=True)
        make_button(path_row, core, "打开", lambda: self._open_dir(config_dir),
                    kind="secondary", padx=tokens.MD, pady=4).pack(side=tk.RIGHT)

        SectionTitle(self, core, "关于本软件").pack(fill=tk.X, pady=(tokens.LG, 0))
        about_card = Card(self, core)
        about_card.pack(fill=tk.X, pady=(tokens.SM, 0))

        self._info_row(about_card.body, "邮箱", "myopenclaw@163.com", WC.TEXT)

        gh_row = tk.Frame(about_card.body, bg=WC.CARD)
        gh_row.pack(fill=tk.X, pady=2)
        tk.Label(gh_row, text="GitHub", font=tokens.FONT_BODY, width=10,
                 bg=WC.CARD, fg=WC.TEXT2, anchor="w").pack(side=tk.LEFT)
        gh_lbl = tk.Label(gh_row, text="https://github.com/fangbb-coder/MyFileManager",
                          font=tokens.FONT_SMALL, bg=WC.CARD, fg=WC.GREEN,
                          cursor="hand2", anchor="w")
        gh_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)
        gh_lbl.bind("<Button-1>", lambda e: self._open_url("https://github.com/fangbb-coder/MyFileManager"))

    def _info_row(self, parent, label, value, color):
        WC = self.core.WC
        row = tk.Frame(parent, bg=WC.CARD)
        row.pack(fill=tk.X, pady=2)
        tk.Label(row, text=label, font=tokens.FONT_BODY, width=10,
                 bg=WC.CARD, fg=WC.TEXT2, anchor="w").pack(side=tk.LEFT)
        tk.Label(row, text=value, font=tokens.FONT_SMALL,
                 bg=WC.CARD, fg=color, anchor="w").pack(side=tk.LEFT, fill=tk.X, expand=True)

    def _sync_theme_label(self):
        is_light = self.core.CURRENT_THEME is self.core._LightTheme
        self.theme_lbl.config(text="浅色" if is_light else "深色")

    def _switch_theme(self):
        self.on_theme_change()
        self._sync_theme_label()

    def _open_url(self, url):
        import webbrowser
        webbrowser.open(url)

    def _open_dir(self, path):
        try:
            path.mkdir(parents=True, exist_ok=True)
            os.startfile(str(path))
        except Exception:
            pass
