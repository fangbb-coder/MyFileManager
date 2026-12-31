"""设置页：主题、权限、保护规则、删除方式与配置位置。"""

import json
import os
import tkinter as tk
from pathlib import Path

from ui.components import policy_text
from ui.components.buttons import make_button
from ui.components.cards import Card, HintLabel, SectionTitle
from ui.pages._common import (
    describe_delete_policy,
    policy_choice_available,
    resolve_delete_policy,
    set_engine_policy,
)
from ui.theme import tokens

# 「删除方式」下拉的选项：策略值 → 界面文字（文案取自 policy_text，不自己拼）。
POLICY_CHOICES = (
    (policy_text.RECYCLE, policy_text.describe_delete_policy(policy_text.RECYCLE, short=True)),
    (policy_text.PERMANENT, policy_text.describe_delete_policy(policy_text.PERMANENT, short=True)),
)


class SettingsPage(tk.Frame):
    def __init__(self, parent, core, on_theme_change):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)
        self.core = core
        self.on_theme_change = on_theme_change
        self.policy_hint = None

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

        # P0-1 / P1-1：删除方式不再是写死的「优先移入回收站（可恢复）」，
        # 而是从引擎策略派生；引擎提供运行时可切换的策略时给出可选开关。
        if policy_choice_available(core):
            self._build_policy_choice(safe_card.body)
            self.policy_hint.config(text=describe_delete_policy(core))
        else:
            # TODO(cleaner 侧): 引擎提供 DELETE_POLICY / set_delete_policy() 后，
            # 本页会自动出现可选开关，无需改这里。
            self.delete_mode_row = self._info_row(
                safe_card.body, "删除方式", describe_delete_policy(core, short=True), WC.TEXT)
            self.policy_hint = HintLabel(
                safe_card.body, self.core, describe_delete_policy(core), bg=WC.CARD,
            )
            self.policy_hint.pack(fill=tk.X, pady=(tokens.XS, 0))
            self.policy_hint.config(
                text=f"说明：当前删除方式为「{describe_delete_policy(core, short=True)}」，"
                     "暂不支持在界面切换；引擎提供删除策略开关"
                     "（DELETE_POLICY / set_delete_policy）后，"
                     "这里会自动出现「回收站 / 永久删除」选项。")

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
        value_lbl = tk.Label(row, text=value, font=tokens.FONT_SMALL,
                             bg=WC.CARD, fg=color, anchor="w")
        value_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)
        return row, value_lbl

    # ---- 删除方式（P0-1 文案派生 / P1-1 选项） ----

    def _build_policy_choice(self, parent):
        """引擎已提供策略开关时的可选控件：下拉框 + 即刻生效。"""
        WC = self.core.WC
        row = tk.Frame(parent, bg=WC.CARD)
        row.pack(fill=tk.X, pady=2)
        tk.Label(row, text="删除方式", font=tokens.FONT_BODY, width=10,
                 bg=WC.CARD, fg=WC.TEXT2, anchor="w").pack(side=tk.LEFT)

        self.policy_var = tk.StringVar(value=_policy_label(self.core))
        menu = tk.OptionMenu(row, self.policy_var,
                             *[label for _key, label in POLICY_CHOICES],
                             command=self._on_policy_change)
        menu.config(font=tokens.FONT_SMALL, bg=WC.CARD, fg=WC.TEXT,
                    activebackground=WC.GREEN_LIGHT, relief="flat", bd=0,
                    highlightthickness=0)
        menu.pack(side=tk.LEFT)
        self.policy_menu = menu

        self.delete_mode_row = (row, None)
        self.policy_hint = HintLabel(
            parent, self.core, policy_text.SIDE_EFFECT_NOTICE, bg=WC.CARD,
        )
        self.policy_hint.pack(fill=tk.X, pady=(tokens.XS, 0))

    def _on_policy_change(self, label):
        key = _label_to_policy(label)
        if key is None:
            return
        # 优先写进引擎；引擎还没提供开关时，至少把选择记进界面配置，
        # 下次打开设置页仍显示用户的选择（并在下方如实标注「未生效」）。
        applied = set_engine_policy(self.core, key)
        if not applied:
            self._save_delete_mode(key)
        if self.policy_hint is not None:
            notice = policy_text.describe_delete_policy(key)
            if not applied:
                notice += "（引擎尚未提供删除策略开关，该选择暂未生效）"
            self.policy_hint.config(text=notice)

    def _sync_policy_label(self):
        """策略被别处改过时同步下拉框。"""
        if not hasattr(self, "policy_var"):
            return
        try:
            self.policy_var.set(_label_from_policy(resolve_delete_policy(self.core)))
        except Exception:
            pass

    def _save_delete_mode(self, policy=None):
        """把删除方式落到界面配置文件（引擎暂不支持运行时开关时的兜底）。"""
        key = policy or resolve_delete_policy(self.core)
        if not key:
            return False
        try:
            path = _config_path()
            data = {}
            if path.exists():
                data = json.loads(path.read_text(encoding="utf-8")) or {}
            data["delete_policy"] = key
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            return True
        except Exception:
            return False

    def _load_delete_mode(self):
        """读取上次保存的删除方式（作为界面记忆；引擎开关优先）。"""
        if not hasattr(self, "policy_var"):
            return
        try:
            data = json.loads(_config_path().read_text(encoding="utf-8"))
        except Exception:
            return
        if data.get("delete_policy") in [key for key, _label in POLICY_CHOICES]:
            self.policy_var.set(_label_from_policy(data["delete_policy"]))

    def _sync_theme_label(self):
        is_light = self.core.CURRENT_THEME is self.core._LightTheme
        self.theme_lbl.config(text="浅色" if is_light else "深色")

    def _switch_theme(self):
        self.on_theme_change()
        self._sync_theme_label()
        self._sync_policy_label()

    def _open_url(self, url):
        import webbrowser
        webbrowser.open(url)

    def _open_dir(self, path):
        try:
            path.mkdir(parents=True, exist_ok=True)
            os.startfile(str(path))
        except Exception:
            pass


# ---------------- 删除方式：界面文字 ↔ 策略值 ----------------
# 与 cleaner 写入的 config.json 共用同一份 APPDATA\GreenCleaner\config.json。

def _config_path():
    return Path(os.environ.get("APPDATA", str(Path.home()))) / "GreenCleaner" / "config.json"


def _label_from_policy(key):
    for value, label in POLICY_CHOICES:
        if value == key:
            return label
    return POLICY_CHOICES[0][1]


def _label_to_policy(label):
    for value, text in POLICY_CHOICES:
        if text == label:
            return value
    return None


def _policy_label(core, explicit=None):
    """当前策略在界面上的文字（与下拉选项同一套文案）。"""
    return _label_from_policy(resolve_delete_policy(core, explicit=explicit))