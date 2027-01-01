"""
文件管理大师(原 cleaner.py)
============================

本文件现在是**兼容壳**:保留 `python cleaner.py` 的全部用法与旧导入路径,
实现已经拆到 engine/ 与 ui/:

    engine.targets   定义与规则(清理项、白名单、保护判定、删除策略)
    engine.winapi    Windows 系统 API(权限、DPI、盘符、还原点、回收站)
    engine.fs_ops    文件系统操作与唯一删除入口 delete_one / delete_many
    engine.scanner   扫描策略与 Scanner
    engine.cleaner   Cleaner 执行器
    engine.analyzer  Analyzer(大文件 / 文件夹 / 重复)
    engine.session   prepare_clean_session(GUI 与 CLI 唯一装配入口)
    engine.cli       CLI 与无头模式(含 _safe_print)

    ui.pages.*       四个页面实装(垃圾清理 / 大文件 / 文件夹大小 / 重复文件)
    ui.components.*  Tk 组件;ui.legacy_app 为旧版主窗口回退
    ui.app           MainWindow 应用骨架(core=本模块注入)

约束:engine/* 不 import tkinter;本文件不含任何 Tk 类,UI 名字经模块级
__getattr__ 惰性导入,因此「无 tkinter 环境 import cleaner」仍然成立。

本机档案 (2026-10-22 起):
  清理规则只写在 machine_profile.py —— 保护名单、本机专属清理项、
  应用缓存自动发现规则、旧版本残留规则。引擎侧只认
  「路径前缀级保护 + 精确豁免 + 目标级跳过」三件套。
"""

import base64
import ctypes
import gc
import hashlib
import json
import logging
import ntpath
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from logging.handlers import RotatingFileHandler
from pathlib import Path

from engine.targets import (  # noqa: F401  兼容再导出
    _PROFILE_LOAD_STATE, _PROFILE_IMPORT_ERROR, _NullProfile, profile_conservative,
    profile_diagnostic, profile_missing, profile_note, APP_NAME, APP_VERSION,
    _APP_DIR, _LOG_FILE, _logger, get_logger, Level, Kind, CleanTarget,
    all_targets_valid, AllowedCommand, build_allowed_command, _CLEAN_TARGET_SPECS,
    _ALL_SPECS, CLEAN_TARGETS, MACHINE_TARGET_IDS, PROTECTED_NAMES,
    _WHITELIST_FILE, _migrate_legacy_appdata, DEFAULT_WHITELIST, load_whitelist,
    sanitize_path_prefixes, save_whitelist, is_whitelisted, is_protected_path,
    locked_app_hint, _SYSTEM_DRIVE, normalize_drive, DELETE_MODE_TRASH,
    DELETE_MODE_PERMANENT, DELETE_MODES, DeletePolicy, _PROTECT_SKIP_REASONS,
    _DELETE_MODE, _TRASH_WARNED, _WHITELIST_CACHE, _SYSTEM_DIR_NAMES,
    _SYSTEM_SUBTREE_NAMES, _SYSTEM_CLEANUP_ALLOW, DeleteResult, DeleteContext,
    trash_supported, _note_trash_unavailable, get_delete_mode, set_delete_mode,
    delete_action_text, _cached_whitelist, _entry_whitelist, _FALLBACK_VARS,
    _long_path, _DEVICE_PREFIXES, _strip_device_prefix, _strip_component_pads,
    _norm_key, _system_dir_keys, _expand_with_fallback, _system_cleanup_allow_keys,
    _is_system_cleanup_target, _hard_block_reason, delete_block_reason,
    _resolve_policy, _mp,
)
from engine.winapi import (  # noqa: F401  兼容再导出
    is_admin, set_dpi_awareness, list_drives, get_disk_usage, create_restore_point,
    empty_recycle_bin, _SHFILEOPSTRUCTW, _FO_DELETE, _FOF_ALLOWUNDO, _FOF_SILENT,
    _FOF_NOCONFIRMATION, _FOF_NOERRORUI, _FOF_WANTNUKEWARNING, move_to_recycle_bin,
    move_to_recycle_bin_batch,
)
from engine.fs_ops import (  # noqa: F401  兼容再导出
    remap_drive_path, expand_path, expand_glob, human_size, safe_remove_file,
    atomic_copy, _remove_files_concurrent, _delete_collected, safe_remove_dir,
    calculate_dir_size, _SKIP_DIRS, _should_skip_dir, scandir_files,
    scandir_files_parallel, _scan_for_deletion, _path_size, _tree_stats,
    _protected_children, _prune_empty_dirs, _recycle_tree, _purge_tree, delete_one,
    delete_many, _merge_delete_stats, delete_path, delete_paths,
)
from engine.scanner import (  # noqa: F401  兼容再导出
    _scan_wild_temp, _version_key, _discover_cache_dirs, _scan_app_cache,
    _scan_keep_newest, _target_is_system_only, _estimate_command_target,
    _COMMAND_TIMEOUTS, _register_cleanmgr_categories, _run_command_target, Scanner,
)
from engine.session import (  # noqa: F401  兼容再导出
    _resolve_level, CleanSession, _describe_skipped, prepare_clean_session,
)
from engine.cleaner import (  # noqa: F401  兼容再导出
    Cleaner,
)
from engine.analyzer import (  # noqa: F401  兼容再导出
    Analyzer,
)


def _tk_present() -> bool:
    """当前解释器是否有可用的 tkinter(等价于拆分前的 TK_AVAILABLE)。"""
    try:
        import tkinter  # noqa: F401
    except Exception:
        return False
    return True


def __getattr__(name):
    """UI 名字惰性导出:保证无 tkinter 环境 import cleaner 仍然成立。"""
    target = _UI_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib
    return getattr(importlib.import_module(target[0]), target[1])


def __dir__():
    return sorted(set(globals()) | set(_UI_EXPORTS))


_UI_EXPORTS = {
    "BigFilesTab": ("ui.pages.large_files", "BigFilesTab"),
    "CURRENT_THEME": ("ui.theme.palette", "CURRENT_THEME"),
    "Card": ("ui.components.legacy", "Card"),
    "CleanerTab": ("ui.pages.junk_files", "CleanerTab"),
    "DuplicateTab": ("ui.pages.duplicate_files", "DuplicateTab"),
    "FolderSizeTab": ("ui.pages.folder_size", "FolderSizeTab"),
    "MainWindow": ("ui.legacy_app", "MainWindow"),
    "TK_AVAILABLE": ("ui.components.legacy", "TK_AVAILABLE"),
    "ThemeManager": ("ui.theme.palette", "ThemeManager"),
    "WC": ("ui.theme.palette", "WC"),
    "_DarkTheme": ("ui.theme.palette", "_DarkTheme"),
    "_LightTheme": ("ui.theme.palette", "_LightTheme"),
    "_RB_CONFIRM_TIMEOUT": ("ui.components.legacy", "_RB_CONFIRM_TIMEOUT"),
    "_build_confirm_dialog": ("ui.components.legacy", "_build_confirm_dialog"),
    "_button_palette": ("ui.components.legacy", "_button_palette"),
    "apply_theme": ("ui.theme.palette", "apply_theme"),
    "ask_typed_confirmation": ("ui.components.legacy", "ask_typed_confirmation"),
    "flat_entry": ("ui.components.legacy", "flat_entry"),
    "get_recycle_bin_size": ("ui.components.legacy", "get_recycle_bin_size"),
    "make_styled_styles": ("ui.components.legacy", "make_styled_styles"),
    "wechat_button": ("ui.components.legacy", "wechat_button"),
    "wechat_optionmenu": ("ui.components.legacy", "wechat_optionmenu"),
}


# ====================== 微信风格配色 ======================

class _LightTheme:
    """浅色主题:Clean Professional(见 DESIGN.md)。

    注意:GREEN 是历史命名,语义上就是主色 Primary(专业蓝)。
    代码中有大量 WC.GREEN 引用,保留名称以避免大规模改动带来的风险。
    """
    BG = "#F5F7FA"            # 应用背景
    CARD = "#FFFFFF"          # 表面
    CARD_ALT = "#FAFBFC"      # 次表面 / 斑马纹
    GREEN = "#2563EB"         # 主色(Primary)
    GREEN_DARK = "#1D4ED8"    # 主色悬停
    GREEN_LIGHT = "#EFF4FF"   # 主色浅底 / 选中
    BLUE = "#2563EB"
    RED = "#DC2626"           # 危险
    RED_DARK = "#B91C1C"
    ORANGE = "#D97706"        # 警告
    SUCCESS = "#16A34A"       # 成功
    TEXT = "#1F2937"
    TEXT2 = "#667085"
    TEXT3 = "#98A2B3"
    BORDER = "#E5E7EB"
    BORDER_LIGHT = "#EEF1F5"
    TAB_BG = "#F2F4F7"
    SEL_BG = "#EFF4FF"
    LOG_BG = "#FFFFFF"
    LOG_FG = "#1F2937"
    ENTRY_BG = "#FFFFFF"
    TREE_HEAD = "#F9FAFB"
    TREE_ODD = "#FFFFFF"
    TREE_EVEN = "#FAFBFC"
    PROGRESS_TROUGH = "#EEF1F5"


class _DarkTheme:
    """深色主题:同一主色体系,降低整体明度。"""
    BG = "#111827"
    CARD = "#1E293B"
    CARD_ALT = "#243247"
    GREEN = "#3B82F6"
    GREEN_DARK = "#2563EB"
    GREEN_LIGHT = "#1E3A5F"
    BLUE = "#3B82F6"
    RED = "#EF4444"
    RED_DARK = "#DC2626"
    ORANGE = "#F59E0B"
    SUCCESS = "#22C55E"
    TEXT = "#E5E7EB"
    TEXT2 = "#9CA3AF"
    TEXT3 = "#6B7280"
    BORDER = "#334155"
    BORDER_LIGHT = "#2A3547"
    TAB_BG = "#243247"
    SEL_BG = "#1E3A5F"
    LOG_BG = "#0F172A"
    LOG_FG = "#CBD5E1"
    ENTRY_BG = "#1E293B"
    TREE_HEAD = "#243247"
    TREE_ODD = "#1E293B"
    TREE_EVEN = "#243247"
    PROGRESS_TROUGH = "#334155"


# 保持 WC 这个名字向后兼容(初始 = 浅色)
class WC:
    BG = _LightTheme.BG
    CARD = _LightTheme.CARD
    CARD_ALT = _LightTheme.CARD_ALT
    GREEN = _LightTheme.GREEN
    GREEN_DARK = _LightTheme.GREEN_DARK
    GREEN_LIGHT = _LightTheme.GREEN_LIGHT
    BLUE = _LightTheme.BLUE
    RED = _LightTheme.RED
    RED_DARK = _LightTheme.RED_DARK
    ORANGE = _LightTheme.ORANGE
    SUCCESS = _LightTheme.SUCCESS
    TEXT = _LightTheme.TEXT
    TEXT2 = _LightTheme.TEXT2
    TEXT3 = _LightTheme.TEXT3
    BORDER = _LightTheme.BORDER
    BORDER_LIGHT = _LightTheme.BORDER_LIGHT
    TAB_BG = _LightTheme.TAB_BG
    SEL_BG = _LightTheme.SEL_BG
    LOG_BG = _LightTheme.LOG_BG
    LOG_FG = _LightTheme.LOG_FG
    ENTRY_BG = _LightTheme.ENTRY_BG
    TREE_HEAD = _LightTheme.TREE_HEAD
    TREE_ODD = _LightTheme.TREE_ODD
    TREE_EVEN = _LightTheme.TREE_EVEN
    PROGRESS_TROUGH = _LightTheme.PROGRESS_TROUGH


# 当前主题(全局,可被 ThemeManager 切换)
CURRENT_THEME = _LightTheme


class ThemeManager:
    """主题切换:维护一组回调,切换时通知所有 widget 重画。"""
    _observers = []

    @classmethod
    def register(cls, fn):
        cls._observers.append(fn)

    @classmethod
    def switch(cls, theme_cls):
        global CURRENT_THEME
        CURRENT_THEME = theme_cls
        # 同步到 WC
        for attr in [a for a in dir(_LightTheme) if not a.startswith("_")]:
            setattr(WC, attr, getattr(theme_cls, attr))
        # 通知所有观察者
        for fn in cls._observers:
            try:
                fn()
            except Exception:
                pass


def apply_theme(theme_cls=None):
    """便捷:切换并广播。"""
    if theme_cls is None:
        theme_cls = _DarkTheme if CURRENT_THEME is _LightTheme else _LightTheme
    ThemeManager.switch(theme_cls)
    return theme_cls


# ====================== 微信风格 UI 组件 ======================

TK_AVAILABLE = True
try:
    import tkinter as tk
    from tkinter import ttk, messagebox, scrolledtext, filedialog
except ImportError:
    # 无 tkinter(CI / Linux / 精简运行环境)时引擎仍必须可导入:
    # tk/ttk 等名字保留为 None,只在 GUI 方法体内被引用,import 期不会解引用。
    TK_AVAILABLE = False

    class _TkConstantShim:
        """无 tkinter 时的 `tk` 占位:只提供控件状态常量。

        GUI 方法里 `tk.NORMAL` 这类常量在 import 时不求值,但单测会在
        无 tkinter 环境直接调用 `_clean_done` 等方法,因此这里补常量;
        真正构造 widget(tk.Frame / tk.Tk ...)会抛带说明的 RuntimeError。
        """

        NORMAL = "normal"
        DISABLED = "disabled"
        ACTIVE = "active"
        LEFT = "left"
        RIGHT = "right"
        TOP = "top"
        BOTTOM = "bottom"
        BOTH = "both"
        X = "x"
        Y = "y"
        HORIZONTAL = "horizontal"
        VERTICAL = "vertical"
        WORD = "word"
        END = "end"
        W = "w"
        E = "e"
        N = "n"
        S = "s"

        def __getattr__(self, name):
            raise RuntimeError(
                f"当前环境没有 tkinter,无法使用 tk.{name}(仅引擎模式可用)"
            )

    tk = _TkConstantShim()
    ttk = scrolledtext = filedialog = None

    class _MessageBoxShim:
        """无 tkinter 时的对话框桩:调用即报错,单测可用 mock.patch 替换。"""

        @staticmethod
        def _unavailable(*_args, **_kwargs):
            raise RuntimeError("当前环境没有 tkinter,对话框不可用")

        showinfo = showerror = showwarning = _unavailable
        askyesno = askokcancel = askquestion = askretrycancel = _unavailable

    messagebox = _MessageBoxShim()


def make_styled_styles():
    """配置 ttk 样式为微信风格。"""
    if not TK_AVAILABLE:
        return
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass

    # Treeview(列表)
    style.configure(
        "WC.Treeview",
        background=WC.CARD,
        fieldbackground=WC.CARD,
        foreground=WC.TEXT,
        rowheight=28,
        font=("Microsoft YaHei UI", 10),
        borderwidth=0,
    )
    style.configure(
        "WC.Treeview.Heading",
        background=WC.TAB_BG,
        foreground=WC.TEXT,
        font=("Microsoft YaHei UI", 10, "bold"),
        relief="flat",
        borderwidth=0,
        padding=(8, 6),
    )
    style.map(
        "WC.Treeview",
        background=[("selected", WC.SEL_BG)],
        foreground=[("selected", WC.TEXT)],
    )
    style.map(
        "WC.Treeview.Heading",
        background=[("active", WC.BORDER)],
    )

    # Notebook(tabs) - 用普通 ttk.Notebook 但锁死 padding,不让选中变小
    style.configure(
        "WC.TNotebook",
        background=WC.BG,
        borderwidth=0,
        tabposition="n",
    )
    style.configure(
        "WC.TNotebook.Tab",
        background=WC.BG,
        foreground=WC.TEXT2,
        font=("Microsoft YaHei UI", 11),
        padding=(24, 12),
        borderwidth=0,
        focuscolor=WC.BG,
    )
    # 强制 selected/active 时所有属性都跟未选中一致(关键!)
    style.map(
        "WC.TNotebook.Tab",
        background=[("selected", WC.BG), ("active", WC.BG), ("!selected", WC.BG)],
        foreground=[("selected", WC.GREEN), ("active", WC.TEXT2), ("!selected", WC.TEXT2)],
        padding=[("selected", (24, 12)), ("active", (24, 12)), ("!selected", (24, 12))],
        font=[("selected", ("Microsoft YaHei UI", 11)),
              ("active", ("Microsoft YaHei UI", 11)),
              ("!selected", ("Microsoft YaHei UI", 11))],
    )

    # Progressbar
    style.configure(
        "WC.Horizontal.TProgressbar",
        troughcolor=WC.BORDER_LIGHT,
        background=WC.GREEN,
        borderwidth=0,
        thickness=6,
    )

    # Combobox
    style.configure(
        "WC.TCombobox",
        fieldbackground=WC.ENTRY_BG,
        background=WC.CARD,
        foreground=WC.TEXT,
        arrowcolor=WC.TEXT2,
        bordercolor=WC.BORDER,
        lightcolor=WC.CARD,
        darkcolor=WC.CARD,
        borderwidth=1,
        relief="flat",
        padding=(8, 5),
    )
    style.map(
        "WC.TCombobox",
        fieldbackground=[("readonly", WC.ENTRY_BG)],
        selectbackground=[("readonly", WC.ENTRY_BG)],
        selectforeground=[("readonly", WC.TEXT)],
        bordercolor=[("focus", WC.GREEN)],
    )




def wechat_optionmenu(parent, variable, values, width=8, **kw):
    """微信风格下拉选择(用 tk.OptionMenu,比 ttk.Combobox 稳)。"""
    if variable.get() not in values:
        if values:
            variable.set(values[0])
    om = tk.OptionMenu(
        parent, variable, *values,
    )
    om.config(
        bg=WC.CARD, fg=WC.TEXT,
        activebackground=WC.GREEN_LIGHT, activeforeground=WC.TEXT,
        highlightthickness=1, highlightbackground=WC.BORDER, highlightcolor=WC.GREEN,
        relief="flat", bd=0,
        font=("Microsoft YaHei UI", 10),
        indicatoron=False,  # 去掉右侧默认的下拉箭头
        width=width,
        padx=6, pady=4,
        cursor="hand2",
    )
    om["menu"].config(
        bg=WC.CARD, fg=WC.TEXT,
        activebackground=WC.GREEN_LIGHT, activeforeground=WC.TEXT,
        font=("Microsoft YaHei UI", 10),
        relief="flat", bd=0,
    )

    def _refresh_theme():
        """主题切换后按新 WC 重设配色(含下拉菜单本身)。"""
        try:
            om.config(
                bg=WC.CARD, fg=WC.TEXT,
                activebackground=WC.GREEN_LIGHT, activeforeground=WC.TEXT,
                highlightbackground=WC.BORDER, highlightcolor=WC.GREEN,
            )
            om["menu"].config(
                bg=WC.CARD, fg=WC.TEXT,
                activebackground=WC.GREEN_LIGHT, activeforeground=WC.TEXT,
            )
        except Exception:
            pass

    om._wc_refresh = _refresh_theme
    return om


def flat_entry(parent, textvariable=None, font=None, **kw):
    """统一输入框样式:1px 浅色边框 + 焦点主色描边。"""
    return tk.Entry(
        parent,
        textvariable=textvariable,
        font=font or ("Microsoft YaHei UI", 10),
        bg=WC.ENTRY_BG, fg=WC.TEXT,
        insertbackground=WC.TEXT,
        selectbackground=WC.SEL_BG, selectforeground=WC.TEXT,
        relief="flat", bd=0,
        highlightthickness=1,
        highlightbackground=WC.BORDER,
        highlightcolor=WC.GREEN,
        **kw,
    )

if TK_AVAILABLE:
    class Card(tk.Frame):
        """微信风格卡片:白底 + 浅边框 + 内边距。
        tkinter 不支持真圆角,用浅色 Frame 包一层模拟。
        """
        def __init__(self, parent, padding=14, **kw):
            super().__init__(
                parent,
                bg=WC.BORDER_LIGHT,
                **kw
            )
            self.inner = tk.Frame(self, bg=WC.CARD)
            self.inner.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)
            # 内边距用一个空 Frame 实现
            self.pad_frame = tk.Frame(self.inner, bg=WC.CARD)
            self.pad_frame.pack(fill=tk.BOTH, expand=True, padx=padding, pady=padding)

        def add(self, widget_class, **kw):
            """添加一个子 widget 到 padding frame。"""
            return widget_class(self.pad_frame, **kw)
else:  # pragma: no cover - 无 tkinter 环境
    class Card:  # type: ignore[no-redef]
        """无 tkinter 时的占位类:保证 `cleaner.Card` 这个名字仍然存在。"""

        def __init__(self, *_args, **_kwargs):
            raise RuntimeError("当前环境没有 tkinter,GUI 组件不可用")


def _button_palette(kind):
    """按当前主题返回 (bg, fg, active_bg, hover_bg)。"""
    return {
        "primary": (WC.GREEN, "#FFFFFF", WC.GREEN_DARK, WC.GREEN_DARK),
        "danger": (WC.RED, "#FFFFFF", WC.RED_DARK, WC.RED_DARK),
        "default": (WC.CARD, WC.TEXT, WC.BORDER, WC.GREEN_LIGHT),
        "ghost": (WC.BG, WC.TEXT, WC.BORDER_LIGHT, WC.GREEN_LIGHT),
    }.get(kind, (WC.GREEN, "#FFFFFF", WC.GREEN_DARK, WC.GREEN_DARK))


def wechat_button(parent, text, command, kind="primary", **kw):
    """微信风按钮:主操作主色 / 危险红色 / 次要白底描边 / 幽灵按钮。"""
    bg, fg, active_bg, _hover_bg = _button_palette(kind)
    font = kw.pop("font", ("Microsoft YaHei UI", 10, "bold" if kind in ("primary", "danger") else "normal"))
    padx = kw.pop("padx", 16)
    pady = kw.pop("pady", 7)
    border = WC.BORDER if kind == "default" else None

    btn = tk.Button(
        parent, text=text, command=command,
        bg=bg, fg=fg, activebackground=active_bg, activeforeground=fg,
        disabledforeground=WC.TEXT3,
        font=font, relief="flat", bd=0,
        highlightthickness=1 if border else 0,
        highlightbackground=border or bg,
        highlightcolor=border or bg,
        padx=padx, pady=pady,
        cursor="hand2",
        **kw
    )

    def _paint(hover=False):
        b, f, ab, hb = _button_palette(kind)
        border_color = WC.BORDER if kind == "default" else b
        try:
            btn.configure(
                bg=hb if hover else b,
                fg=f,
                activebackground=ab,
                activeforeground=f,
                highlightbackground=border_color,
                highlightcolor=border_color,
            )
        except Exception:
            pass

    btn.bind("<Enter>", lambda _e: _paint(True))
    btn.bind("<Leave>", lambda _e: _paint(False))
    return btn


def ask_typed_confirmation(parent, title: str, prompt: str, expected: str) -> bool:
    """要求用户在 Toplevel 输入框中敲入 expected 字符串才返回 True。

    用于高危操作的「强确认」(比 messagebox.askyesno 更严格):
    - 默认焦点在 Entry
    - 回车即确认
    - 取消按钮 / 关闭窗口 → False

    测试友好:把对话框构造与 modal 等待拆开 — _build_confirm_dialog 单独可测。
    """
    if not TK_AVAILABLE:
        return False
    state = _build_confirm_dialog(parent, title, prompt, expected)
    if state is None:
        return False
    dlg = state["dlg"]
    parent.wait_window(dlg)
    return state["result"]["ok"]


def _build_confirm_dialog(parent, title: str, prompt: str, expected: str):
    """构造强确认对话框,返回包含 dlg/entry/on_ok/on_cancel/result 的 state dict。

    不调 wait_window,便于单元测试(测试只需要 entry.get() 验证 on_ok 逻辑)。
    返回 None 表示 TK 不可用。
    """
    if not TK_AVAILABLE:
        return None
    dlg = tk.Toplevel(parent)
    dlg.title(title)
    dlg.geometry("520x260")
    dlg.configure(bg=WC.BG)
    dlg.transient(parent.winfo_toplevel())
    dlg.grab_set()
    result = {"ok": False}

    def _on_ok():
        if entry.get().strip() == expected:
            result["ok"] = True
            dlg.destroy()
        else:
            err_lbl.config(text=f"输入不正确,请重新输入(应为 {expected!r})", fg=WC.RED)

    def _on_cancel():
        result["ok"] = False
        dlg.destroy()

    tk.Label(
        dlg, text=title, font=("Microsoft YaHei UI", 13, "bold"),
        bg=WC.BG, fg=WC.TEXT,
    ).pack(anchor=tk.W, padx=16, pady=(14, 4))
    tk.Label(
        dlg, text=prompt, font=("Microsoft YaHei UI", 10),
        bg=WC.BG, fg=WC.TEXT2, justify=tk.LEFT, wraplength=480,
    ).pack(anchor=tk.W, padx=16, pady=(0, 8))

    entry_frame = tk.Frame(dlg, bg=WC.BG)
    entry_frame.pack(fill=tk.X, padx=16, pady=(0, 4))
    tk.Label(entry_frame, text="输入:", font=("Microsoft YaHei UI", 10),
             bg=WC.BG, fg=WC.TEXT).pack(side=tk.LEFT, padx=(0, 6))
    entry = flat_entry(entry_frame, font=("Consolas", 11))
    entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)

    err_lbl = tk.Label(dlg, text="", font=("Microsoft YaHei UI", 9),
                       bg=WC.BG, fg=WC.RED)
    err_lbl.pack(anchor=tk.W, padx=16, pady=(0, 4))

    btn_row = tk.Frame(dlg, bg=WC.BG)
    btn_row.pack(fill=tk.X, padx=16, pady=(6, 14))
    wechat_button(btn_row, "取消", _on_cancel, kind="default").pack(side=tk.RIGHT, padx=(8, 0))
    wechat_button(btn_row, "确认执行", _on_ok, kind="danger").pack(side=tk.RIGHT)

    entry.focus_set()
    dlg.bind("<Return>", lambda _e: _on_ok())
    dlg.bind("<Escape>", lambda _e: _on_cancel())
    dlg.protocol("WM_DELETE_WINDOW", _on_cancel)

    return {"dlg": dlg, "entry": entry, "on_ok": _on_ok,
            "on_cancel": _on_cancel, "result": result}


# 清空回收站前的确认弹窗最长等待时间(秒)。
# 后台清理线程要同步等主线程把弹窗做完;没有上限的话,一旦 after() 回调
# 因为窗口销毁/模态嵌套而没跑到,后台线程就会永久 wait,界面永久 busy。
_RB_CONFIRM_TIMEOUT = 300.0


def get_recycle_bin_size(drive: str = None) -> int:
    """估算回收站当前占用字节数。失败返回 0。"""
    try:
        letter = normalize_drive(drive) if drive else _SYSTEM_DRIVE
        rb = Path(f"{letter}:\\") / "$Recycle.Bin"
        if not rb.exists():
            return 0
        total = 0
        for root, dirs, files in os.walk(rb):
            for f in files:
                try:
                    total += (Path(root) / f).stat().st_size
                except (PermissionError, OSError):
                    continue
        return total
    except Exception:
        return 0


# ====================== 主窗口:4 个 Tab ======================


class CleanerTab:
    """Tab 1: 垃圾清理(原功能)"""
    def __init__(self, parent, log_fn, status_fn):
        self.parent = tk.Frame(parent, bg=WC.BG)
        self.log = log_fn
        # UI 调整:任务进度条已统一在主窗口顶部,直接用主窗口的 set_status 即可
        # (不再在本 Tab 里包装同步顶部进度)
        self.set_status = status_fn
        self.busy = False
        self.scanner = None
        self.cleaner = None
        self.scan_results = {}
        self.check_vars = {}

        self._build()

    def _build(self):
        """顶层调度:把 UI 拆为三个子区域,各自由专门方法构建。

        task-fix-action-bar-hidden: pack 顺序至关重要。
        原 序:disk_card(TOP) -> list_card(TOP, expand=True) -> action_card(TOP)
        问题:list_card 先 pack 且 expand=True,会抢占全部剩余空间,
              导致后 pack 的 action_card 无空间渲染,扫描/清理按钮不可见。
        正确序:disk_card(TOP) -> action_card(BOTTOM) -> list_card(TOP, expand=True)
              顶部和底部固定区域先布局,list_card 再 expand 抢剩余中间空间,
              这是 tkinter pack 的经典模式。
        """
        self._build_disk_card()
        self._build_action_bar()
        self._build_targets_tree()
        # 初始
        self._refresh_disk()
        self._refresh_list()

    def _build_disk_card(self):
        """顶部:磁盘选择 + 磁盘信息 + 可清理总量。"""
        disk_card = Card(self.parent, padding=14)
        disk_card.pack(fill=tk.X, padx=0, pady=(0, 8))

        top = tk.Frame(disk_card.pad_frame, bg=WC.CARD)
        top.pack(fill=tk.X)

        # 左:磁盘信息
        left = tk.Frame(top, bg=WC.CARD)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # 磁盘选择行:默认系统盘,可选其他磁盘
        sel_row = tk.Frame(left, bg=WC.CARD)
        sel_row.pack(fill=tk.X, pady=(0, 6))
        tk.Label(sel_row, text="目标磁盘", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.drive_var = tk.StringVar(value=_SYSTEM_DRIVE)
        self.drive_menu = wechat_optionmenu(
            sel_row, self.drive_var, list_drives(), width=6,
        )
        self.drive_menu.pack(side=tk.LEFT)
        # tk.OptionMenu 不会触发 <<OptionMenuVarChanged>> 虚拟事件(实测只走
        # StringVar 的 write trace),所以用 trace 监听变量变化。
        self._drive_trace = self.drive_var.trace_add(
            "write", lambda *a: self._on_drive_changed()
        )
        tk.Label(sel_row, text="系统级操作(组件存储/休眠/卷影)仅对系统盘生效",
                 font=("Microsoft YaHei UI", 8),
                 bg=WC.CARD, fg=WC.TEXT3, anchor="w").pack(side=tk.LEFT, padx=(10, 0))

        self.disk_total_lbl = tk.Label(left, text="C 盘总容量: -",
                                       font=("Microsoft YaHei UI", 10),
                                       bg=WC.CARD, fg=WC.TEXT2, anchor=tk.W)
        self.disk_total_lbl.pack(anchor=tk.W)
        self.disk_used_lbl = tk.Label(left, text="已用 / 可用: -",
                                      font=("Microsoft YaHei UI", 10),
                                      bg=WC.CARD, fg=WC.TEXT2, anchor=tk.W)
        self.disk_used_lbl.pack(anchor=tk.W, pady=(2, 6))
        self.disk_bar = ttk.Progressbar(left, maximum=100, value=0, mode="determinate",
                                        style="WC.Horizontal.TProgressbar")
        self.disk_bar.pack(fill=tk.X, pady=(0, 4))
        self.disk_percent_lbl = tk.Label(left, text="使用率: -",
                                         font=("Microsoft YaHei UI", 9),
                                         bg=WC.CARD, fg=WC.TEXT3, anchor=tk.W)
        self.disk_percent_lbl.pack(anchor=tk.W)

        # 右:可清理
        right = tk.Frame(top, bg=WC.CARD, width=220)
        right.pack(side=tk.RIGHT, fill=tk.Y)
        tk.Label(right, text="可清理", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(anchor=tk.E)
        self.cleanable_lbl = tk.Label(right, text="0 B",
                                      font=("Microsoft YaHei UI", 22, "bold"),
                                      bg=WC.CARD, fg=WC.GREEN)
        self.cleanable_lbl.pack(anchor=tk.E)
        self.cleanable_files_lbl = tk.Label(right, text="0 个文件",
                                            font=("Microsoft YaHei UI", 9),
                                            bg=WC.CARD, fg=WC.TEXT3)
        self.cleanable_files_lbl.pack(anchor=tk.E)
        # UI 调整(task-ui-adjust):原右侧的"本次进度"卡片已移除,统一到
        # MainWindow 顶部的全局任务进度条(所有 Tab 共享),避免 CleanerTab 内
        # 与底部 status_bar 的 progress 重复。

    def _build_targets_tree(self):
        """中部:三档清理项树(可滚动卡片,带全选/反选/仅安全)。"""
        list_card = Card(self.parent, padding=8)
        list_card.pack(fill=tk.BOTH, expand=True, padx=0, pady=8)

        # 标题行
        title_row = tk.Frame(list_card.pad_frame, bg=WC.CARD)
        title_row.pack(fill=tk.X, pady=(2, 6))
        tk.Label(title_row, text="清理项", font=("Microsoft YaHei UI", 11, "bold"),
                 bg=WC.CARD, fg=WC.TEXT).pack(side=tk.LEFT)
        btn_row = tk.Frame(title_row, bg=WC.CARD)
        btn_row.pack(side=tk.RIGHT)
        for label, cmd in [
            ("全选", self._select_all),
            ("反选", self._select_invert),
            ("仅安全", self._select_safe_only),
        ]:
            b = wechat_button(btn_row, label, cmd, kind="ghost",
                              font=("Microsoft YaHei UI", 9), padx=10, pady=3)
            b.pack(side=tk.LEFT, padx=2)

        # 列表容器
        list_frame = tk.Frame(list_card.pad_frame, bg=WC.CARD)
        list_frame.pack(fill=tk.BOTH, expand=True)
        canvas = tk.Canvas(list_frame, bg=WC.CARD, highlightthickness=0, borderwidth=0)
        scroll = ttk.Scrollbar(list_frame, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.list_inner = tk.Frame(canvas, bg=WC.CARD)
        self._canvas_window = canvas.create_window((0, 0), window=self.list_inner, anchor="nw")
        self.list_inner.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        canvas.bind(
            "<Configure>",
            lambda e: canvas.itemconfigure(self._canvas_window, width=e.width)
        )
        def _on_mousewheel(event):
            canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
        canvas.bind_all("<MouseWheel>", _on_mousewheel)

    def _build_action_bar(self):
        """底部:操作区(扫描/刷新/白名单 + 选项 + 取消/清理)。

        task-fix-action-bar-hidden: 用 side=BOTTOM 从底部布局,
        确保不被 list_card(expand=True) 抢占空间。pack 顺序见 _build() 注释。
        """
        action_card = Card(self.parent, padding=14)
        action_card.pack(side=tk.BOTTOM, fill=tk.X, padx=0, pady=0)

        act_top = tk.Frame(action_card.pad_frame, bg=WC.CARD)
        act_top.pack(fill=tk.X)

        # 第一行只放主要操作；第二行放清理选项，避免小窗口挤压按钮文字。
        left_act = tk.Frame(act_top, bg=WC.CARD)
        left_act.pack(side=tk.LEFT)
        self.scan_btn = wechat_button(left_act, "扫描", self._on_scan, kind="primary")
        self.scan_btn.pack(side=tk.LEFT, padx=(0, 8))
        self.refresh_btn = wechat_button(left_act, "刷新磁盘", self._refresh_disk, kind="default")
        self.refresh_btn.pack(side=tk.LEFT, padx=(0, 8))
        self.wl_btn = wechat_button(left_act, "白名单", self._on_whitelist, kind="default")
        self.wl_btn.pack(side=tk.LEFT)

        right_act = tk.Frame(act_top, bg=WC.CARD)
        right_act.pack(side=tk.RIGHT)
        self.cancel_btn = wechat_button(right_act, "取消", self._on_cancel, kind="default", state=tk.DISABLED)
        self.cancel_btn.pack(side=tk.RIGHT, padx=(8, 0))
        self.clean_btn = wechat_button(right_act, "一键清理", self._on_clean, kind="danger")
        self.clean_btn.pack(side=tk.RIGHT)

        options = tk.Frame(action_card.pad_frame, bg=WC.CARD)
        options.pack(fill=tk.X, pady=(8, 0))
        self.create_restore_var = tk.IntVar(value=1)
        tk.Checkbutton(options, text="清理前创建还原点",
                       variable=self.create_restore_var,
                       bg=WC.CARD, fg=WC.TEXT,
                       activebackground=WC.CARD, activeforeground=WC.TEXT,
                       selectcolor=WC.CARD,
                       font=("Microsoft YaHei UI", 9), relief="flat", bd=0
                       ).pack(side=tk.LEFT)
        self.empty_recycle_var = tk.IntVar(value=1)
        tk.Checkbutton(options, text="同时清空回收站",
                       variable=self.empty_recycle_var,
                       bg=WC.CARD, fg=WC.TEXT,
                       activebackground=WC.CARD, activeforeground=WC.TEXT,
                       selectcolor=WC.CARD,
                       font=("Microsoft YaHei UI", 9), relief="flat", bd=0
                       ).pack(side=tk.LEFT, padx=(16, 0))

    def _selected_drive(self) -> str:
        """当前选中的目标磁盘(归一化为单字母)。"""
        return normalize_drive(self.drive_var.get())

    def _set_drive_enabled(self, enabled: bool):
        """扫描/清理期间锁死磁盘选择。

        不锁会有两个真实故障:
          1) 扫描进行中切盘 → 扫描线程还在写旧盘的结果,
             _scan_done 回来后把旧盘结果灌进新盘的界面
          2) 清理进行中切盘 → Cleaner 实例固化了旧盘,
             但回收站清空用的是界面上的新盘,盘符对不上
        """
        state = tk.NORMAL if enabled else tk.DISABLED
        try:
            self.drive_menu.config(state=state)
        except Exception:
            pass

    def _on_drive_changed(self, *_args):
        """切换目标磁盘:清空旧扫描结果,刷新磁盘信息。"""
        drive = self._selected_drive()
        if self.scan_results:
            self.log(f"[磁盘] 目标切换为 {drive} 盘,已清空上次扫描结果", "info")
            self.scan_results = {}
            self._refresh_list()
        self._update_cleanable_summary()
        self._refresh_disk()

    def _refresh_disk(self):
        drive = self._selected_drive()
        info = get_disk_usage(drive)
        if info.get("error") or not info.get("total"):
            # 磁盘不可读(未就绪/无权限):清空显示,避免残留上一个盘的数字
            self.disk_total_lbl.config(text=f"{drive} 盘: 不可用")
            self.disk_used_lbl.config(text="已用 / 可用: -")
            self.disk_bar["value"] = 0
            self.disk_percent_lbl.config(text="使用率: -", fg=WC.TEXT3)
            self.set_status(f"{drive} 盘不可用")
            return
        self.disk_total_lbl.config(text=f"{drive} 盘总容量: {human_size(info['total'])}")
        self.disk_used_lbl.config(text=f"已用 {human_size(info['used'])} / 可用 {human_size(info['free'])}")
        pct = info["percent"]
        self.disk_bar["value"] = pct
        self.disk_percent_lbl.config(text=f"使用率: {pct:.1f}%", fg=WC.RED if pct > 85 else (WC.ORANGE if pct > 70 else WC.TEXT3))
        self.set_status(f"磁盘就绪 {drive} 盘 {pct:.1f}%")

    def _render_target_row(self, parent, target, name_color, tag_text):
        """渲染单个清理项行(用于三档分组复用)。"""
        r = self.scan_results.get(target["id"], {})
        size = r.get("size", 0)
        files = r.get("files", 0)
        exists = r.get("exists", False)
        scanned = target["id"] in self.scan_results

        row = tk.Frame(parent, bg=WC.CARD)
        row.pack(fill=tk.X, padx=2, pady=3)

        var = self.check_vars.get(target["id"])
        if var is None:
            var = tk.IntVar(value=1 if target["level"] in (Level.SAFE, Level.LOCAL) else 0)
            self.check_vars[target["id"]] = var
            var.trace_add("write", lambda *a: self._on_check_changed())
        chk = tk.Checkbutton(
            row, variable=var,
            bg=WC.CARD, fg=WC.TEXT,
            activebackground=WC.CARD, activeforeground=WC.TEXT,
            selectcolor=WC.CARD, relief="flat", bd=0, highlightthickness=0
        )
        chk.pack(side=tk.LEFT, padx=(6, 4), pady=8)

        mid = tk.Frame(row, bg=WC.CARD)
        mid.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, pady=8)
        display = target["name"] + (f"  {tag_text}" if tag_text else "")
        tk.Label(mid, text=display,
                 font=("Microsoft YaHei UI", 10, "bold"),
                 bg=WC.CARD, fg=name_color, anchor=tk.W
                 ).pack(anchor=tk.W)
        tk.Label(mid, text=target["desc"],
                 font=("Microsoft YaHei UI", 8),
                 bg=WC.CARD, fg=WC.TEXT3, anchor=tk.W, wraplength=480
                 ).pack(anchor=tk.W)

        right = tk.Frame(row, bg=WC.CARD)
        right.pack(side=tk.RIGHT, padx=12, pady=8)
        if scanned and exists and size > 0:
            tk.Label(right, text=human_size(size),
                     font=("Microsoft YaHei UI", 12, "bold"),
                     bg=WC.CARD, fg=WC.GREEN
                     ).pack(anchor=tk.E)
            tk.Label(right, text=f"{files} 个文件",
                     font=("Microsoft YaHei UI", 8),
                     bg=WC.CARD, fg=WC.TEXT3
                     ).pack(anchor=tk.E)
        elif scanned:
            tk.Label(right, text="—", font=("Microsoft YaHei UI", 12),
                     bg=WC.CARD, fg=WC.TEXT3).pack(anchor=tk.E)
        else:
            tk.Label(right, text="未扫描", font=("Microsoft YaHei UI", 9),
                     bg=WC.CARD, fg=WC.TEXT3).pack(anchor=tk.E)

    def _render_section_header(self, parent, title, color, count, total_size, levels=()):
        """渲染分组标题(安全/本机优化/谨慎/高级),可带组内全选/反选按钮。"""
        hdr = tk.Frame(parent, bg=WC.CARD)
        hdr.pack(fill=tk.X, padx=4, pady=(10, 4))
        size_str = f" · 已发现 {human_size(total_size)}" if total_size else ""
        tk.Label(hdr,
                 text=f"● {title} ({count} 项){size_str}",
                 font=("Microsoft YaHei UI", 9, "bold"),
                 bg=WC.CARD, fg=color, anchor=tk.W
                 ).pack(side=tk.LEFT)
        if levels:
            self._add_group_buttons(hdr, levels)

    def _add_group_buttons(self, parent, levels):
        """在分组标题右侧加「全选 / 反选」,只作用于该分组。"""
        btn_row = tk.Frame(parent, bg=WC.CARD)
        btn_row.pack(side=tk.RIGHT)
        wechat_button(
            btn_row, "全选", lambda: self._set_group_checked(levels, True),
            kind="ghost", font=("Microsoft YaHei UI", 8), padx=8, pady=2,
        ).pack(side=tk.LEFT, padx=2)
        wechat_button(
            btn_row, "反选", lambda: self._set_group_checked(levels, None),
            kind="ghost", font=("Microsoft YaHei UI", 8), padx=8, pady=2,
        ).pack(side=tk.LEFT, padx=2)

    def _group_target_ids(self, levels):
        """返回指定档位档的清理项 id 列表(levels 为 Level 集合)。"""
        wanted = {lv.value if hasattr(lv, "value") else str(lv) for lv in levels}
        return [t["id"] for t in CLEAN_TARGETS
                if (t.get("level").value if hasattr(t.get("level"), "value")
                    else str(t.get("level"))) in wanted]

    def _set_group_checked(self, levels, value):
        """组内全选(value=True)或反选(value=None)。"""
        for tid in self._group_target_ids(levels):
            var = self.check_vars.get(tid)
            if var is None:
                continue
            var.set(1 - var.get() if value is None else (1 if value else 0))

    def _refresh_list(self):
        """四档分组渲染:safe / local / caution / advanced,advanced 默认折叠。"""
        for w in self.list_inner.winfo_children():
            w.destroy()
        # 按 level 分桶
        buckets = {"safe": [], "local": [], "caution": [], "advanced": []}
        for t in CLEAN_TARGETS:
            buckets.setdefault(t.get("level", "safe"), []).append(t)
        # 计算每组已扫描大小
        def group_total(level_items):
            total = 0
            for t in level_items:
                r = self.scan_results.get(t["id"], {})
                total += r.get("size", 0)
            return total
        # ====== 一、安全组 ======
        safe_items = buckets["safe"]
        safe_total = group_total(safe_items)
        self._render_section_header(
            self.list_inner, "安全(默认勾选,放心清理)", WC.GREEN,
            len(safe_items), safe_total, levels=(Level.SAFE,),
        )
        for t in safe_items:
            self._render_target_row(self.list_inner, t, WC.TEXT, "")
        # ====== 一-2、本机优化组(通用缓存规则) ======
        local_items = buckets["local"]
        local_total = group_total(local_items)
        self._render_section_header(
            self.list_inner, "本机优化(通用缓存规则,默认勾选)", WC.BLUE,
            len(local_items), local_total, levels=(Level.LOCAL,),
        )
        for t in local_items:
            self._render_target_row(self.list_inner, t, WC.BLUE, "★ 优化")
        # ====== 二、谨慎组 ======
        caution_items = buckets["caution"]
        caution_total = group_total(caution_items)
        self._render_section_header(
            self.list_inner, "谨慎(默认不勾,可能影响加速或无法卸载旧更新)", WC.ORANGE,
            len(caution_items), caution_total, levels=(Level.CAUTION,),
        )
        for t in caution_items:
            # 本机档案来源的项额外打标(可能同时是「谨慎」和「优化」)
            tag = "★ 优化 · ⚠ 谨慎" if t.get("source") == "machine" else "⚠ 谨慎"
            self._render_target_row(self.list_inner, t, WC.ORANGE, tag)
        # ====== 三、高级组(折叠) ======
        advanced_items = buckets["advanced"]
        advanced_total = group_total(advanced_items)
        # 标题行带展开/收起按钮
        adv_hdr = tk.Frame(self.list_inner, bg=WC.CARD)
        adv_hdr.pack(fill=tk.X, padx=4, pady=(10, 4))
        adv_title_color = WC.RED
        self.adv_expanded = getattr(self, "adv_expanded", False)
        adv_arrow = "▼" if self.adv_expanded else "▶"
        adv_size_str = f" · 已发现 {human_size(advanced_total)}" if advanced_total else ""
        adv_title_lbl = tk.Label(
            adv_hdr,
            text=f"{adv_arrow} 高级({len(advanced_items)} 项 · 系统级操作,谨慎使用){adv_size_str}",
            font=("Microsoft YaHei UI", 9, "bold"),
            bg=WC.CARD, fg=adv_title_color, anchor=tk.W, cursor="hand2",
        )
        adv_title_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self._add_group_buttons(adv_hdr, (Level.ADVANCED,))
        # 容器,根据状态 pack/forget
        self.adv_container = tk.Frame(self.list_inner, bg=WC.CARD)
        for t in advanced_items:
            self._render_target_row(self.adv_container, t, WC.RED, "▲ 高级")

        def _toggle_advanced(_evt=None):
            self.adv_expanded = not getattr(self, "adv_expanded", False)
            if self.adv_expanded:
                self.adv_container.pack(fill=tk.X, pady=(0, 6))
                adv_title_lbl.config(text=adv_title_lbl.cget("text").replace("▶", "▼", 1))
            else:
                self.adv_container.pack_forget()
                adv_title_lbl.config(text=adv_title_lbl.cget("text").replace("▼", "▶", 1))
        adv_title_lbl.bind("<Button-1>", _toggle_advanced)
        if self.adv_expanded:
            self.adv_container.pack(fill=tk.X, pady=(0, 6))

    def _select_all(self):
        for v in self.check_vars.values():
            v.set(1)

    def _select_invert(self):
        for v in self.check_vars.values():
            v.set(1 - v.get())

    def _select_safe_only(self):
        """仅安全 = 通用安全项 + 本机专属项(本机项都是实测过的可再生缓存)。"""
        for t in CLEAN_TARGETS:
            self.check_vars[t["id"]].set(1 if t["level"] in (Level.SAFE, Level.LOCAL) else 0)

    def _on_check_changed(self):
        """任一勾选状态变化 → 刷新可清理统计。"""
        try:
            self._update_cleanable_summary()
        except Exception:
            pass

    def _update_cleanable_summary(self):
        total = 0
        files = 0
        for tid, var in self.check_vars.items():
            if var.get():
                r = self.scan_results.get(tid, {})
                total += r.get("size", 0)
                files += r.get("files", 0)
        self.cleanable_lbl.config(text=human_size(total))
        self.cleanable_files_lbl.config(text=f"{files:,} 个文件")

    def _on_whitelist(self):
        """弹窗:配置白名单(扩展名 + 路径前缀)。"""
        wl = load_whitelist()
        dlg = tk.Toplevel(self.parent)
        dlg.title("清理白名单")
        dlg.geometry("640x520")
        dlg.configure(bg=WC.BG)
        dlg.transient(self.parent.winfo_toplevel())

        # 顶部说明
        tk.Label(
            dlg, text="清理白名单",
            font=("Microsoft YaHei UI", 14, "bold"),
            bg=WC.BG, fg=WC.TEXT
        ).pack(anchor=tk.W, padx=16, pady=(14, 4))
        tk.Label(
            dlg, text="匹配的文件/路径,清理时会自动跳过(已在清理项中的文件)。\n"
                     "扩展名示例:.env,.key  |  路径示例:C:\\Users\\me\\projects",
            font=("Microsoft YaHei UI", 9),
            bg=WC.BG, fg=WC.TEXT2, justify=tk.LEFT
        ).pack(anchor=tk.W, padx=16)

        # 扩展名区
        ext_card = Card(dlg, padding=12)
        ext_card.pack(fill=tk.BOTH, expand=True, padx=16, pady=(12, 6))
        tk.Label(ext_card.pad_frame, text="扩展名 / 文件名(每行一个)",
                 font=("Microsoft YaHei UI", 10, "bold"),
                 bg=WC.CARD, fg=WC.TEXT).pack(anchor=tk.W)
        ext_text = scrolledtext.ScrolledText(
            ext_card.pad_frame, height=8,
            font=("Consolas", 10), relief="flat", bd=1,
            bg=CURRENT_THEME.LOG_BG, fg=CURRENT_THEME.LOG_FG,
            highlightthickness=1, highlightbackground=WC.BORDER,
        )
        ext_text.pack(fill=tk.BOTH, expand=True, pady=(6, 0))
        ext_text.insert("1.0", "\n".join(wl.get("extensions", [])))

        # 路径前缀区
        path_card = Card(dlg, padding=12)
        path_card.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 6))
        tk.Label(path_card.pad_frame, text="路径前缀(每行一个,绝对路径)",
                 font=("Microsoft YaHei UI", 10, "bold"),
                 bg=WC.CARD, fg=WC.TEXT).pack(anchor=tk.W)
        path_text = scrolledtext.ScrolledText(
            path_card.pad_frame, height=5,
            font=("Consolas", 10), relief="flat", bd=1,
            bg=CURRENT_THEME.LOG_BG, fg=CURRENT_THEME.LOG_FG,
            highlightthickness=1, highlightbackground=WC.BORDER,
        )
        path_text.pack(fill=tk.BOTH, expand=True, pady=(6, 0))
        path_text.insert("1.0", "\n".join(wl.get("path_prefixes", [])))

        # 按钮行
        btn_row = tk.Frame(dlg, bg=WC.BG)
        btn_row.pack(fill=tk.X, padx=16, pady=14)
        def _save():
            exts = [e.strip() for e in ext_text.get("1.0", tk.END).splitlines() if e.strip()]
            paths = [p.strip() for p in path_text.get("1.0", tk.END).splitlines() if p.strip()]
            try:
                save_whitelist({"extensions": exts, "path_prefixes": paths})
                self.log(
                    f"[白名单] 已保存:{len(exts)} 个扩展名,{len(paths)} 个路径前缀", "ok"
                )
                dlg.destroy()
            except Exception as e:
                messagebox.showerror("错误", str(e), parent=dlg)
        wechat_button(btn_row, "取消", dlg.destroy, kind="default"
                      ).pack(side=tk.RIGHT, padx=(8, 0))
        wechat_button(btn_row, "保存", _save, kind="primary"
                      ).pack(side=tk.RIGHT)

    def _on_scan(self):
        if self.busy:
            self.log("上一次操作还没结束,稍等", "warn")
            return
        try:
            self.log("[按钮] 收到扫描请求", "info")
            self.busy = True
            self.scan_btn.config(state=tk.DISABLED)
            self.clean_btn.config(state=tk.DISABLED)
            self.cancel_btn.config(state=tk.NORMAL)
            self._set_drive_enabled(False)
            self._refresh_disk()
            drive = self._selected_drive()
            self.set_status(f"扫描 {drive} 盘中...", 0)
            self.scanner = Scanner(
                log_callback=lambda *a, **kw: self.log(a[0] if a else ""),
                progress_callback=lambda *a, **kw: self.set_status(
                    a[1] if len(a) > 1 else "", a[0] if a else 0
                ),
                drive=drive,
            )
            threading.Thread(target=self._scan_worker, daemon=True).start()
        except Exception as e:
            self.busy = False
            self.scan_btn.config(state=tk.NORMAL)
            self.clean_btn.config(state=tk.NORMAL)
            self.cancel_btn.config(state=tk.DISABLED)
            self._set_drive_enabled(True)
            self.log(f"启动扫描失败: {e}", "err")
            import traceback
            self.log(traceback.format_exc(), "err")

    def _scan_worker(self):
        try:
            self.scanner.scan_all()
        except Exception as e:
            self.log(f"扫描出错: {e}", "err")
            import traceback
            self.log(traceback.format_exc(), "err")
        finally:
            self.parent.after(0, self._scan_done)

    def _scan_done(self):
        # 防御:扫描期间目标盘被改过(理论上已由 _set_drive_enabled 锁住,
        # 但 UI 锁只是尽力而为),结果与当前盘不符时直接丢弃,别把旧盘结果
        # 灌进新盘界面。
        scanned_drive = getattr(self.scanner, "drive", None) if self.scanner else None
        current = self._selected_drive()
        if scanned_drive and normalize_drive(scanned_drive) != current:
            self.log(
                f"[磁盘] 扫描期间目标盘已从 {normalize_drive(scanned_drive)} 盘"
                f"切换到 {current} 盘,本次扫描结果已丢弃,请重新扫描",
                "warn",
            )
            self.scan_results = {}
        else:
            self.scan_results = self.scanner.results if self.scanner else {}
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.clean_btn.config(state=tk.NORMAL)
        self.cancel_btn.config(state=tk.DISABLED)
        self._set_drive_enabled(True)
        self.set_status("扫描完成", 1.0)
        self._refresh_list()
        self._update_cleanable_summary()
        self._refresh_disk()

    def _on_clean(self):
        if self.busy:
            return
        selected = [tid for tid, v in self.check_vars.items() if v.get()]
        if not selected:
            messagebox.showwarning("提示", "请先勾选要清理的项")
            return
        if not self.scan_results:
            if not messagebox.askyesno("未扫描", "还没扫描过,是否直接清理?"):
                return

        drive = self._selected_drive()
        # 会话装配:白名单加载、目标级筛选、高级项门禁、还原点全部在引擎里,
        # GUI 只负责把「用户勾选 / 逐项确认 / 汇总确认」这三步接进回调。
        session = prepare_clean_session(
            selected,
            drive=drive,
            policy=get_delete_mode(),
            ui_confirm=self._confirm_clean_session,
            confirm_advanced=self._confirm_advanced_targets,
            log=lambda msg, *a, **k: self.log(msg, "info"),
        )
        if not session.ok:
            if session.message and session.message != "用户取消":
                self.log(f"[中止] {session.message}", "warn")
                messagebox.showwarning("已中止", session.message)
            return

        self.busy = True
        self.scan_btn.config(state=tk.DISABLED)
        self.clean_btn.config(state=tk.DISABLED)
        self.cancel_btn.config(state=tk.NORMAL)
        self._set_drive_enabled(False)
        # 没有高级项时,「清理前创建还原点」勾选项才需要单独处理
        # (有高级项时 prepare_clean_session 已强制创建并要求成功)
        if self.create_restore_var.get() and not session.needs_restore_point:
            self.set_status("正在创建系统还原点...", 0)
            self.log("[备份] 创建系统还原点 ...", "info")
            if create_restore_point():
                self.log("  -> 还原点已创建", "ok")
            else:
                self.log("  -> 还原点创建失败(继续清理)", "warn")
        self.cleaner = Cleaner(
            log_callback=lambda *a, **kw: self.log(a[0] if a else ""),
            progress_callback=lambda *a, **kw: self.set_status(
                a[1] if len(a) > 1 else "", a[0] if a else 0
            ),
            whitelist=session.whitelist,
            drive=drive,
            policy=session.policy,
        )
        threading.Thread(target=self._clean_worker, args=(session.ids,), daemon=True).start()

    def _confirm_clean_session(self, session) -> bool:
        """会话装配的「汇总确认」回调:先告知被剔除的项,再列清理清单。"""
        grouped = {}
        for item in session.skipped:
            grouped.setdefault(item["reason"], []).append(item)
        drive = self._selected_drive()
        for reason, items in grouped.items():
            names = "、".join(i["name"] for i in items[:3])
            more = f"等 {len(items)} 个" if len(items) > 3 else ""
            if reason.startswith("需要管理员权限"):
                self.log(
                    f"[权限] 当前非管理员,已跳过 {len(items)} 个系统级操作: {names}{more}",
                    "warn",
                )
                messagebox.showwarning(
                    "需要管理员权限",
                    f"以下系统级操作需要管理员权限,本次将跳过:\n\n"
                    f"{names}{more}\n\n"
                    f"如需执行,请右键 exe 选择「以管理员身份运行」后重试。\n"
                    f"（其余用户级清理项不受影响。）",
                )
            elif reason.startswith("保守模式"):
                self.log(
                    f"[保护] 保护档案未加载,已禁用 {len(items)} 个高级项: {names}{more}",
                    "warn",
                )
                messagebox.showwarning(
                    "保守模式",
                    "未加载 machine_profile.py,本次不执行任何高级系统操作。\n\n"
                    f"已跳过: {names}{more}",
                )
            elif reason.startswith("系统级操作仅对"):
                self.log(
                    f"[磁盘] 目标为 {drive} 盘,已跳过 {len(items)} 个"
                    f"系统级操作(仅对系统盘生效)",
                    "warn",
                )

        targets = session.targets
        local = [t for t in targets if t["level"] == Level.LOCAL]
        caution = [t for t in targets if t["level"] == Level.CAUTION]
        advanced = [t for t in targets if t["level"] == Level.ADVANCED]
        total_freed = sum(self.scan_results.get(t["id"], {}).get("size", 0)
                          for t in targets)
        msg = f"将清理 {len(targets)} 个项目,预计可释放 {human_size(total_freed)}。\n\n"
        msg += f"目标磁盘: {drive} 盘\n"
        msg += f"删除方式: {delete_action_text(session.policy)}\n"
        if local:
            names = "、".join(t["name"] for t in local[:3])
            more = f"等 {len(local)} 个" if len(local) > 3 else ""
            msg += f"★ 包含本机优化项(通用缓存规则): {names}{more}\n"
        if caution:
            names = "、".join(t["name"] for t in caution[:3])
            more = f"等 {len(caution)} 个" if len(caution) > 3 else ""
            msg += f"⚠ 包含谨慎项: {names}{more}\n"
        if advanced:
            names = "、".join(t["name"] for t in advanced[:3])
            more = f"等 {len(advanced)} 个" if len(advanced) > 3 else ""
            msg += f"▲ 包含高级系统操作: {names}{more}\n"
        msg += "\n是否继续?"
        return messagebox.askyesno("确认清理", msg)

    def _confirm_advanced_targets(self, advanced_targets) -> bool:
        """高级项逐项强确认(会话装配回调),并确认还原点承诺。"""
        for t in advanced_targets:
            if not self._confirm_advanced_target(t):
                self.log(f"[取消] 用户在高级项 {t['name']} 二次确认时取消", "warn")
                return False
        return self._ensure_restore_point_before_advanced(advanced_targets)

    def _confirm_advanced_target(self, target) -> bool:
        """高级项二次确认。返回 True 表示用户确认继续。"""
        tid = target["id"]
        # 专项告警
        if tid == "hibernation_disable":
            return messagebox.askyesno(
                "确认:关闭休眠",
                "即将执行 `powercfg /h off` 关闭休眠功能。\n\n"
                "• 释放 hiberfil.sys(可达内存大小,4-16 GB)\n"
                "• 关闭后无法进入休眠状态(笔记本合盖可能直接关机)\n"
                "• 快速启动仍可使用\n"
                "• 需重启才能重新启用休眠\n\n"
                "是否继续?",
            )
        if tid == "vss_shadow_cleanup":
            return messagebox.askyesno(
                "确认:删除卷影副本",
                "即将执行 `vssadmin delete shadows /for=C: /oldest /quiet`。\n\n"
                "• 删除 C 盘最旧的卷影副本(系统还原点)\n"
                "• 会大幅释放空间,但**会丢失可恢复的系统还原点**\n"
                "• 已通过创建新还原点做了补救(若该步骤成功)\n\n"
                "是否继续?",
            )
        # 默认高级项:要求输入 DELETE 确认
        return ask_typed_confirmation(
            self.parent,
            title=f"确认:{target['name']}",
            prompt=(
                f"目标:{target['name']}\n"
                f"详情:{target['desc']}\n\n"
                f"如确认执行,请在下方输入 DELETE(大写)以继续:"
            ),
            expected="DELETE",
        )

    def _ensure_restore_point_before_advanced(self, advanced_targets) -> bool:
        """高级项前的还原点硬约束:已勾选自动创建则信任;否则强制确认。"""
        if self.create_restore_var.get():
            return True
        # 没勾选「清理前创建还原点」,但要执行高级项 → 二次确认
        names = "、".join(t["name"] for t in advanced_targets[:3])
        more = f"等 {len(advanced_targets)} 个" if len(advanced_targets) > 3 else ""
        return messagebox.askyesno(
            "强烈建议先建还原点",
            f"即将执行的高级操作( {names}{more} )风险较高。\n\n"
            f"你尚未勾选「清理前创建还原点」。\n"
            f"继续操作前是否同意自动创建一次还原点?\n\n"
            f"选「否」将中止本次清理。",
        )

    def _clean_worker(self, selected):
        self._clean_start_ts = time.time()
        try:
            result = self.cleaner.clean_all(selected)
            # UX 改进:明确的错误反馈 — "X 个文件无法访问,已跳过"
            errors = result.get("errors", 0)
            skipped = result.get("skipped", 0)
            if errors:
                self.log(
                    f"⚠ {errors} 个文件无法访问,已跳过(权限不足或被占用)", "warn",
                )
            if skipped:
                self.log(f"  其中 {skipped} 个命中白名单已跳过", "info")

            # UX 改进:回收站二次确认(显示体积)
            if self.empty_recycle_var.get():
                drive = self._selected_drive()
                rb_size = get_recycle_bin_size(drive)
                size_str = human_size(rb_size) if rb_size else "未知"
                self.log(
                    f"[回收站] {drive} 盘当前占用 {size_str},准备清空 ...", "info",
                )
                if self._request_recycle_empty(rb_size):
                    self.log("  -> 回收站已清空", "ok")
                else:
                    self.log("  -> 回收站未清空(用户取消 / 清空失败 / 等待确认超时)", "warn")

            elapsed = time.time() - self._clean_start_ts
            self._clean_result = dict(result or {})
            recycled = int((result or {}).get("recycled", 0) or 0)
            if recycled:
                self.log(
                    f"🎉 清理完成!已移入回收站 {result['removed']} 个文件"
                    f"(约 {human_size(recycled)}),请清空回收站以真正释放空间 "
                    f"(用时 {elapsed:.1f}s)",
                    "ok",
                )
            else:
                self.log(
                    f"🎉 清理完成!共释放 {human_size(result['freed'])},"
                    f"删除 {result['removed']} 个文件 (用时 {elapsed:.1f}s)",
                    "ok",
                )
        except Exception as e:
            self.log(f"清理出错: {e}", "err")
        finally:
            self.parent.after(0, self._clean_done)

    def _request_recycle_empty(self, rb_size: int) -> bool:
        """同步等主线程做完「清空回收站」确认,返回是否已清空。

        P0 死锁修复:
          1) **先**创建事件对象再 after(0, ...)。原来的顺序是反的,
             主线程若在 after 回调里就执行到 set(),此时 _rb_event 还没赋值,
             后台线程随后创建并 wait 一个永远不会被 set 的事件 —— 永久阻塞。
          2) 等待必须带超时。弹窗因窗口销毁 / 模态嵌套没跑完时,
             后台线程也要能退出,保证 finally 里的 _clean_done 一定执行。
        """
        event = threading.Event()
        self._rb_event = event
        self._rb_success = False
        try:
            self.parent.after(0, lambda: self._confirm_and_empty_recycle(rb_size))
        except Exception as e:
            _logger.warning("调度回收站确认弹窗失败: %s", e)
            return False
        if not event.wait(_RB_CONFIRM_TIMEOUT):
            _logger.warning("等待回收站确认超时(%.0fs),本次跳过清空",
                            _RB_CONFIRM_TIMEOUT)
            return False
        return bool(getattr(self, "_rb_success", False))

    def _confirm_and_empty_recycle(self, rb_size: int):
        """UX:清空回收站前二次确认,显示体积。"""
        size_str = human_size(rb_size) if rb_size else "未知体积"
        drive = self._selected_drive()
        try:
            ok = messagebox.askyesno(
                "确认:清空回收站",
                f"即将清空 {drive} 盘回收站,当前占用 {size_str}。\n\n"
                f"清空后将无法从回收站恢复。\n\n是否继续?",
            )
            if ok:
                self._rb_success = bool(empty_recycle_bin(drive))
            else:
                self.log("[回收站] 用户取消", "info")
                self._rb_success = False
        except Exception as e:
            _logger.warning("清空回收站确认异常: %s", e)
            self._rb_success = False
        finally:
            ev = getattr(self, "_rb_event", None)
            if ev is not None:
                ev.set()

    def _clean_done(self):
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.clean_btn.config(state=tk.NORMAL)
        self.cancel_btn.config(state=tk.DISABLED)
        self._set_drive_enabled(True)
        self.set_status("清理完成", 1.0)
        self.scan_results = {}
        self._refresh_list()
        self._refresh_disk()
        self._update_cleanable_summary()
        recycled = int((getattr(self, "_clean_result", {}) or {}).get("recycled", 0) or 0)
        if recycled:
            messagebox.showinfo(
                "完成",
                f"清理完成!文件已移入回收站(约 {human_size(recycled)}),"
                "请清空回收站以真正释放磁盘空间。\n\n"
                "建议重启浏览器使缓存完全生效。",
            )
        else:
            messagebox.showinfo(
                "完成", "清理完成!建议重启浏览器使缓存完全生效。",
            )

    def _on_cancel(self):
        if self.scanner:
            self.scanner.cancel()
        if self.cleaner:
            self.cleaner.cancel()
        self.log("已请求取消,请稍候...", "warn")


class BigFilesTab:
    """Tab 2: 大文件扫描"""
    def __init__(self, parent, log_fn, status_fn):
        self.parent = tk.Frame(parent, bg=WC.BG)
        self.log = log_fn
        self.set_status = status_fn
        self.busy = False
        self.analyzer = None
        self._build()

    def _build(self):
        # 工具栏
        bar = Card(self.parent, padding=12)
        bar.pack(fill=tk.X, padx=0, pady=(0, 8))
        bar_inner = bar.pad_frame

        # 工具栏分行：第一行目录与扫描操作，第二行筛选，第三行排除规则。
        # 用 grid 给路径列伸缩，避免右侧按钮在窄窗口或高 DPI 下被挤出。
        top = tk.Frame(bar_inner, bg=WC.CARD)
        top.pack(fill=tk.X)
        top.columnconfigure(1, weight=1)

        tk.Label(top, text="扫描目录", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.path_var = tk.StringVar(value=str(Path.home()))
        path_entry = flat_entry(top, self.path_var)
        path_entry.grid(row=0, column=1, sticky="ew", padx=(0, 8), ipady=5)

        browse_btn = wechat_button(top, "浏览", self._browse, kind="default")
        browse_btn.grid(row=0, column=2, padx=(0, 8))

        self.scan_btn = wechat_button(top, "开始扫描", self._on_scan, kind="primary")
        self.scan_btn.grid(row=0, column=3, padx=(0, 8))
        self.cancel_btn = wechat_button(top, "取消", self._on_cancel, kind="default")
        self.cancel_btn.config(state=tk.DISABLED)
        self.cancel_btn.grid(row=0, column=4)

        filt = tk.Frame(bar_inner, bg=WC.CARD)
        filt.pack(fill=tk.X, pady=(10, 0))

        tk.Label(filt, text="最小文件", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.min_size_var = tk.StringVar(value="100")
        size_combo = wechat_optionmenu(filt, self.min_size_var, ["10", "50", "100", "500", "1024"], width=6)
        size_combo.pack(side=tk.LEFT, padx=(0, 4))
        tk.Label(filt, text="MB", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 16))

        tk.Label(filt, text="显示数量", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.top_n_var = tk.StringVar(value="100")
        n_combo = wechat_optionmenu(filt, self.top_n_var, ["50", "100", "200", "500"], width=5)
        n_combo.pack(side=tk.LEFT, padx=(0, 16))

        tk.Label(filt, text="修改时间", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.time_var = tk.StringVar(value="不限")
        time_combo = wechat_optionmenu(
            filt, self.time_var,
            ["不限", "近 1 年", "近 2 年", "近 5 年"], width=8
        )
        time_combo.pack(side=tk.LEFT)

        exclude = tk.Frame(bar_inner, bg=WC.CARD)
        exclude.pack(fill=tk.X, pady=(10, 0))
        tk.Label(exclude, text="文件类型", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.ext_var = tk.StringVar(value="全部")
        ext_options = ["全部", "视频(.mp4,.mkv,.avi)", "图片(.jpg,.png,.psd)",
                       "压缩包(.zip,.rar,.7z)", "镜像(.iso)", "可执行(.exe,.msi)"]
        ext_combo = wechat_optionmenu(exclude, self.ext_var, ext_options, width=20)
        ext_combo.pack(side=tk.LEFT, padx=(0, 16))
        tk.Label(exclude, text="排除目录", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 8))
        self.skip_var = tk.StringVar(value="node_modules,.git,.venv,__pycache__")
        skip_entry = flat_entry(exclude, self.skip_var)
        skip_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)

        # 结果区
        result_card = Card(self.parent, padding=8)
        result_card.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)

        cols = ("size", "path", "mtime")
        self.tree = ttk.Treeview(result_card.pad_frame, columns=cols, show="headings",
                                 style="WC.Treeview", selectmode="extended")
        self.tree.heading("size", text="大小")
        self.tree.heading("path", text="路径")
        self.tree.heading("mtime", text="修改时间")
        self.tree.column("size", width=120, anchor=tk.E)
        self.tree.column("path", width=600, anchor=tk.W)
        self.tree.column("mtime", width=180, anchor=tk.W)
        self.tree.tag_configure("odd", background=WC.CARD)
        self.tree.tag_configure("even", background=WC.CARD_ALT)
        scroll = ttk.Scrollbar(result_card.pad_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # 右键菜单
        self.tree.bind("<Button-3>", self._show_context_menu)
        self.context_menu = tk.Menu(self.tree, tearoff=0)
        self.context_menu.add_command(label="在资源管理器中打开", command=self._open_in_explorer)
        self.context_menu.add_command(label="复制路径", command=self._copy_path)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="复制所选到...", command=self._copy_selected)
        self.context_menu.add_command(label="移动所选到...", command=self._move_selected)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="删除所选", command=self._delete_selected)

    def _browse(self):
        d = filedialog.askdirectory(title="选择扫描目录", initialdir=self.path_var.get())
        if d:
            self.path_var.set(d)

    def _show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            if item not in self.tree.selection():
                self.tree.selection_set(item)
            self.context_menu.tk_popup(event.x_root, event.y_root)

    def _get_selected_path(self):
        sel = self.tree.selection()
        if not sel:
            return None
        return self.tree.item(sel[0])["values"][1]

    def _open_in_explorer(self):
        p = self._get_selected_path()
        if p and os.path.exists(p):
            subprocess.run(["explorer", "/select,", p])

    def _copy_path(self):
        p = self._get_selected_path()
        if p:
            self.parent.clipboard_clear()
            self.parent.clipboard_append(p)
            self.log(f"已复制: {p}", "ok")

    def _get_selected_paths(self):
        paths = []
        for iid in self.tree.selection():
            vals = self.tree.item(iid).get("values") or []
            if len(vals) > 1:
                paths.append(str(vals[1]))
        return paths

    def _copy_selected(self):
        self._transfer_selected(move=False)

    def _move_selected(self):
        self._transfer_selected(move=True)

    def _transfer_selected(self, move):
        paths = [p for p in self._get_selected_paths() if os.path.exists(p)]
        if not paths:
            return
        dest = filedialog.askdirectory(title="选择目标文件夹")
        if not dest:
            return
        if move and not messagebox.askyesno(
            "确认移动",
            f"将 {len(paths)} 个文件移动到:\n{dest}\n\n移动后源文件将被删除,是否继续?",
        ):
            return
        op = "移动" if move else "复制"
        self.log(f"[大文件] 开始{op} {len(paths)} 个文件到 {dest}", "info")
        threading.Thread(
            target=self._transfer_worker, args=(paths, dest, move), daemon=True
        ).start()

    def _transfer_worker(self, paths, dest, move):
        ok = fail = 0
        op = "移动" if move else "复制"
        for src in paths:
            try:
                target = os.path.join(dest, os.path.basename(src))
                if os.path.exists(target):
                    base, ext = os.path.splitext(os.path.basename(src))
                    i = 1
                    while os.path.exists(target):
                        target = os.path.join(dest, f"{base} ({i}){ext}")
                        i += 1
                if move:
                    shutil.move(src, target)
                else:
                    shutil.copy2(src, target)
                ok += 1
            except Exception as e:
                fail += 1
                self.log(f"[大文件] {op}失败: {src}: {e}", "err")
        self.parent.after(0, self._transfer_done, ok, fail, move)

    def _transfer_done(self, ok, fail, move):
        op = "移动" if move else "复制"
        self.log(
            f"[大文件] {op}完成: 成功 {ok} 个" + (f", 失败 {fail} 个" if fail else ""),
            "ok" if fail == 0 else "warn",
        )
        if move:
            for iid in list(self.tree.get_children()):
                vals = self.tree.item(iid).get("values") or []
                if len(vals) > 1 and not os.path.exists(str(vals[1])):
                    self.tree.delete(iid)

    def _delete_selected(self):
        paths = [p for p in self._get_selected_paths() if os.path.exists(p)]
        if not paths:
            return
        action = delete_action_text()
        preview = "\n".join(paths[:10])
        if len(paths) > 10:
            preview += f"\n... 以及另外 {len(paths) - 10} 个文件"
        if not messagebox.askyesno(
            "确认删除", f"将以下 {len(paths)} 个文件{action}?\n\n{preview}"
        ):
            return
        stats = delete_paths(paths)
        msg = f"[大文件] 已{action} {stats['ok']} 个"
        if stats["errors"]:
            msg += f", 失败 {stats['errors']} 个"
        if stats["skipped"]:
            msg += f", 跳过(受保护) {stats['skipped']} 个"
        self.log(msg, "ok" if not stats["errors"] else "warn")
        for iid in list(self.tree.get_children()):
            vals = self.tree.item(iid).get("values") or []
            if len(vals) > 1 and str(vals[1]) in set(paths) \
                    and not os.path.exists(str(vals[1])):
                self.tree.delete(iid)

    def _on_scan(self):
        if self.busy:
            return
        try:
            min_size_mb = int(self.min_size_var.get())
            top_n = int(self.top_n_var.get())
            path = self.path_var.get().strip()
        except ValueError:
            messagebox.showerror("错误", "最小大小和数量必须是数字")
            return
        if not path or not Path(path).exists():
            messagebox.showerror("错误", f"目录不存在: {path}")
            return

        # 解析扩展名过滤
        ext_filter = None
        ext_choice = self.ext_var.get()
        if ext_choice != "全部":
            # 解析括号里的扩展名
            try:
                inside = ext_choice.split("(", 1)[1].rstrip(")")
                ext_filter = {"." + e.lstrip(".").lower()
                              for e in inside.split(",") if e.strip()}
            except Exception:
                ext_filter = None

        # 解析时间过滤
        min_mtime = 0
        time_choice = self.time_var.get()
        if time_choice != "不限":
            years = {"近 1 年": 1, "近 2 年": 2, "近 5 年": 5}.get(time_choice, 0)
            if years:
                min_mtime = (datetime.now() - timedelta(days=365 * years)).timestamp()

        # 解析排除目录
        skip_raw = self.skip_var.get().strip()
        extra_skip = {s.strip() for s in skip_raw.split(",") if s.strip()} if skip_raw else None

        # 清空结果
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.busy = True
        self.scan_btn.config(state=tk.DISABLED)
        self.cancel_btn.config(state=tk.NORMAL)
        self.set_status(f"扫描 {path} ...", 0)
        ext_msg = f",{ext_choice}" if ext_filter else ""
        time_msg = f",{time_choice}" if min_mtime else ""
        skip_msg = f",排除 {len(extra_skip)} 个目录" if extra_skip else ""
        self.log(
            f"[大文件] 开始扫描: {path} (≥ {min_size_mb} MB{ext_msg}{time_msg},"
            f" Top {top_n}{skip_msg})", "info"
        )
        self.analyzer = Analyzer(
            log_callback=lambda *a, **kw: self.log(a[0] if a else ""),
            progress_callback=lambda *a, **kw: self.set_status(
                a[1] if len(a) > 1 else "", a[0] if a else 0
            ),
        )
        threading.Thread(
            target=self._scan_worker,
            args=(path, min_size_mb * 1024 * 1024, top_n, ext_filter, min_mtime, extra_skip),
            daemon=True
        ).start()

    def _scan_worker(self, path, min_size, top_n, ext_filter, min_mtime, extra_skip):
        try:
            results = self.analyzer.find_large_files(
                path, min_size=min_size, top_n=top_n,
                min_mtime=min_mtime,
                ext_filter=ext_filter,
                extra_skip=extra_skip,
            )
            for i, r in enumerate(results):
                tag = "even" if i % 2 else "odd"
                mtime = datetime.fromtimestamp(r["mtime"]).strftime("%Y-%m-%d %H:%M")
                self.parent.after(0, lambda r=r, tag=tag, mtime=mtime: self.tree.insert(
                    "", "end", values=(human_size(r["size"]), r["path"], mtime), tags=(tag,)
                ))
            self.log(f"[大文件] 完成,显示 {len(results)} 个", "ok")
        except Exception as e:
            self.log(f"[大文件] 扫描出错: {e}", "err")
        finally:
            self.parent.after(0, self._scan_done)

    def _scan_done(self):
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.cancel_btn.config(state=tk.DISABLED)
        self.set_status("扫描完成", 1.0)

    def _on_cancel(self):
        if self.analyzer:
            self.analyzer.cancel()
        self.log("已请求取消,请稍候...", "warn")


class FolderSizeTab:
    """Tab 3: 文件夹大小排序"""
    def __init__(self, parent, log_fn, status_fn):
        self.parent = tk.Frame(parent, bg=WC.BG)
        self.log = log_fn
        self.set_status = status_fn
        self.busy = False
        self.analyzer = None
        self._build()

    def _build(self):
        bar = Card(self.parent, padding=12)
        bar.pack(fill=tk.X, padx=0, pady=(0, 8))

        top = tk.Frame(bar.pad_frame, bg=WC.CARD)
        top.pack(fill=tk.X)
        top.columnconfigure(1, weight=1)

        tk.Label(top, text="扫描目录", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.path_var = tk.StringVar(value=str(Path.home()))
        path_entry = flat_entry(top, self.path_var)
        path_entry.grid(row=0, column=1, sticky="ew", padx=(0, 8), ipady=5)

        browse_btn = wechat_button(top, "浏览", self._browse, kind="default")
        browse_btn.grid(row=0, column=2, padx=(0, 8))

        self.scan_btn = wechat_button(top, "开始扫描", self._on_scan, kind="primary")
        self.scan_btn.grid(row=0, column=3, padx=(0, 8))
        self.cancel_btn = wechat_button(top, "取消", self._on_cancel, kind="default")
        self.cancel_btn.config(state=tk.DISABLED)
        self.cancel_btn.grid(row=0, column=4)

        filt = tk.Frame(bar.pad_frame, bg=WC.CARD)
        filt.pack(fill=tk.X, pady=(10, 0))
        tk.Label(filt, text="递归深度", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.depth_var = tk.StringVar(value="3")
        depth_combo = wechat_optionmenu(filt, self.depth_var, ["1", "2", "3", "4", "5"], width=4)
        depth_combo.pack(side=tk.LEFT, padx=(0, 4))
        tk.Label(filt, text="层", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 16))

        tk.Label(filt, text="显示数量", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.top_n_var = tk.StringVar(value="50")
        n_combo = wechat_optionmenu(filt, self.top_n_var, ["20", "50", "100", "200"], width=5)
        n_combo.pack(side=tk.LEFT)

        # 结果区
        result_card = Card(self.parent, padding=8)
        result_card.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)

        cols = ("size", "files", "path")
        self.tree = ttk.Treeview(result_card.pad_frame, columns=cols, show="headings",
                                 style="WC.Treeview", selectmode="extended")
        self.tree.heading("size", text="大小")
        self.tree.heading("files", text="文件数")
        self.tree.heading("path", text="路径")
        self.tree.column("size", width=120, anchor=tk.E)
        self.tree.column("files", width=100, anchor=tk.E)
        self.tree.column("path", width=700, anchor=tk.W)
        self.tree.tag_configure("odd", background=WC.CARD)
        self.tree.tag_configure("even", background=WC.CARD_ALT)
        scroll = ttk.Scrollbar(result_card.pad_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # 右键菜单
        self.tree.bind("<Button-3>", self._show_context_menu)
        self.context_menu = tk.Menu(self.tree, tearoff=0)
        self.context_menu.add_command(label="在资源管理器中打开", command=self._open_in_explorer)
        self.context_menu.add_command(label="复制路径", command=self._copy_path)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="复制所选到...", command=self._copy_selected)
        self.context_menu.add_command(label="移动所选到...", command=self._move_selected)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="删除所选", command=self._delete_selected)

    def _browse(self):
        d = filedialog.askdirectory(title="选择扫描目录", initialdir=self.path_var.get())
        if d:
            self.path_var.set(d)

    def _show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            if item not in self.tree.selection():
                self.tree.selection_set(item)
            self.context_menu.tk_popup(event.x_root, event.y_root)

    def _get_selected_path(self):
        sel = self.tree.selection()
        if not sel:
            return None
        return self.tree.item(sel[0])["values"][2]

    def _open_in_explorer(self):
        p = self._get_selected_path()
        if p and os.path.exists(p):
            subprocess.run(["explorer", p])

    def _copy_path(self):
        p = self._get_selected_path()
        if p:
            self.parent.clipboard_clear()
            self.parent.clipboard_append(p)
            self.log(f"[文件夹] 已复制路径: {p}", "ok")

    def _get_selected_paths(self):
        paths = []
        for iid in self.tree.selection():
            vals = self.tree.item(iid).get("values") or []
            if len(vals) > 2:
                paths.append(str(vals[2]))
        return paths

    def _copy_selected(self):
        self._transfer_selected(move=False)

    def _move_selected(self):
        self._transfer_selected(move=True)

    def _transfer_selected(self, move):
        if self.busy:
            return
        paths = [p for p in self._get_selected_paths() if os.path.isdir(p)]
        if not paths:
            return
        dest = filedialog.askdirectory(title="选择目标文件夹")
        if not dest:
            return
        dest_abs = os.path.abspath(dest)
        for src in paths:
            src_abs = os.path.abspath(src)
            try:
                if os.path.commonpath([src_abs, dest_abs]) == src_abs:
                    messagebox.showerror("无法操作", f"目标不能是源文件夹自身或其子目录:\n{src}")
                    return
            except ValueError:
                pass
            if move and os.path.normcase(os.path.dirname(src_abs)) == os.path.normcase(dest_abs):
                messagebox.showerror("无法移动", f"目标位置与源文件夹当前位置相同:\n{src}")
                return
        if move and not messagebox.askyesno(
            "确认移动", f"将 {len(paths)} 个文件夹移动到:\n{dest}\n\n是否继续?"
        ):
            return
        op = "移动" if move else "复制"
        self.busy = True
        self.scan_btn.config(state=tk.DISABLED)
        self.log(f"[文件夹] 开始{op} {len(paths)} 个文件夹到 {dest}", "info")
        threading.Thread(
            target=self._transfer_worker, args=(paths, dest, move), daemon=True
        ).start()

    def _transfer_worker(self, paths, dest, move):
        ok = fail = 0
        op = "移动" if move else "复制"
        for src in paths:
            try:
                name = os.path.basename(os.path.normpath(src))
                target = os.path.join(dest, name)
                if os.path.exists(target):
                    i = 1
                    while os.path.exists(target):
                        target = os.path.join(dest, f"{name} ({i})")
                        i += 1
                if move:
                    shutil.move(src, target)
                else:
                    shutil.copytree(src, target)
                ok += 1
            except Exception as e:
                fail += 1
                self.log(f"[文件夹] {op}失败: {src}: {e}", "err")
        self.parent.after(0, self._transfer_done, ok, fail, move)

    def _transfer_done(self, ok, fail, move):
        op = "移动" if move else "复制"
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.log(
            f"[文件夹] {op}完成: 成功 {ok} 个" + (f", 失败 {fail} 个" if fail else ""),
            "ok" if fail == 0 else "warn",
        )
        if move:
            for iid in list(self.tree.get_children()):
                vals = self.tree.item(iid).get("values") or []
                if len(vals) > 2 and not os.path.exists(str(vals[2])):
                    self.tree.delete(iid)

    def _delete_selected(self):
        paths = [p for p in self._get_selected_paths() if os.path.isdir(p)]
        if not paths:
            return
        action = delete_action_text()
        preview = "\n".join(paths[:10])
        if len(paths) > 10:
            preview += f"\n... 以及另外 {len(paths) - 10} 个文件夹"
        if not messagebox.askyesno(
            "确认删除", f"将以下 {len(paths)} 个文件夹{action}?\n\n{preview}"
        ):
            return
        stats = delete_paths(paths)
        msg = f"[文件夹] 已{action} {stats['ok']} 个"
        if stats["errors"]:
            msg += f", 失败 {stats['errors']} 个"
        if stats["skipped"]:
            msg += f", 跳过(受保护) {stats['skipped']} 个"
        self.log(msg, "ok" if not stats["errors"] else "warn")
        for iid in list(self.tree.get_children()):
            vals = self.tree.item(iid).get("values") or []
            if len(vals) > 2 and str(vals[2]) in set(paths) \
                    and not os.path.exists(str(vals[2])):
                self.tree.delete(iid)

    def _on_scan(self):
        if self.busy:
            return
        try:
            depth = int(self.depth_var.get())
            top_n = int(self.top_n_var.get())
            path = self.path_var.get().strip()
        except ValueError:
            messagebox.showerror("错误", "深度和数量必须是数字")
            return
        if not path or not Path(path).exists():
            messagebox.showerror("错误", f"目录不存在: {path}")
            return

        for item in self.tree.get_children():
            self.tree.delete(item)

        self.busy = True
        self.scan_btn.config(state=tk.DISABLED)
        self.cancel_btn.config(state=tk.NORMAL)
        self.set_status(f"扫描 {path} ...", 0)
        self.log(f"[文件夹] 开始扫描: {path} (深度 {depth}, Top {top_n})", "info")
        self.analyzer = Analyzer(
            log_callback=lambda *a, **kw: self.log(a[0] if a else ""),
            progress_callback=lambda *a, **kw: self.set_status(
                a[1] if len(a) > 1 else "", a[0] if a else 0
            ),
        )
        threading.Thread(
            target=self._scan_worker, args=(path, depth, top_n),
            daemon=True
        ).start()

    def _scan_worker(self, path, depth, top_n):
        try:
            results = self.analyzer.find_large_dirs(path, top_n=top_n, max_depth=depth)
            for i, r in enumerate(results):
                tag = "even" if i % 2 else "odd"
                self.parent.after(0, lambda r=r, tag=tag: self.tree.insert(
                    "", "end",
                    values=(human_size(r["size"]), f"{r['files']:,}", r["path"]),
                    tags=(tag,)
                ))
            self.log(f"[文件夹] 完成,显示 {len(results)} 个", "ok")
        except Exception as e:
            self.log(f"[文件夹] 扫描出错: {e}", "err")
        finally:
            self.parent.after(0, self._scan_done)

    def _scan_done(self):
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.cancel_btn.config(state=tk.DISABLED)
        self.set_status("扫描完成", 1.0)

    def _on_cancel(self):
        if self.analyzer:
            self.analyzer.cancel()
        self.log("已请求取消,请稍候...", "warn")


class DuplicateTab:
    """Tab 4: 重复文件查找"""
    def __init__(self, parent, log_fn, status_fn):
        self.parent = tk.Frame(parent, bg=WC.BG)
        self.log = log_fn
        self.set_status = status_fn
        self.busy = False
        self.analyzer = None
        self.duplicates = []  # 全部组
        self.check_vars = {}  # path -> IntVar
        self._build()

    def _build(self):
        # 工具栏
        bar = Card(self.parent, padding=12)
        bar.pack(fill=tk.X, padx=0, pady=(0, 8))

        top = tk.Frame(bar.pad_frame, bg=WC.CARD)
        top.pack(fill=tk.X)
        top.columnconfigure(1, weight=1)

        tk.Label(top, text="扫描目录", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.path_var = tk.StringVar(value=str(Path.home() / "Documents"))
        path_entry = flat_entry(top, self.path_var)
        path_entry.grid(row=0, column=1, sticky="ew", padx=(0, 8), ipady=5)

        browse_btn = wechat_button(top, "浏览", self._browse, kind="default")
        browse_btn.grid(row=0, column=2, padx=(0, 8))

        self.scan_btn = wechat_button(top, "查找重复", self._on_scan, kind="primary")
        self.scan_btn.grid(row=0, column=3, padx=(0, 8))
        self.cancel_btn = wechat_button(top, "取消", self._on_cancel, kind="default")
        self.cancel_btn.config(state=tk.DISABLED)
        self.cancel_btn.grid(row=0, column=4)

        actions = tk.Frame(bar.pad_frame, bg=WC.CARD)
        actions.pack(fill=tk.X, pady=(10, 0))
        tk.Label(actions, text="最小文件", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.min_size_var = tk.StringVar(value="1")
        size_combo = wechat_optionmenu(actions, self.min_size_var, ["1", "10", "50", "100", "500"], width=5)
        size_combo.pack(side=tk.LEFT, padx=(0, 4))
        tk.Label(actions, text="MB", font=("Microsoft YaHei UI", 10),
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT)

        self.summary_lbl = tk.Label(actions, text="", font=("Microsoft YaHei UI", 10),
                                    bg=WC.CARD, fg=WC.GREEN)
        self.summary_lbl.pack(side=tk.LEFT, padx=(20, 6))
        expand_btn = wechat_button(actions, "▼ 全部展开", self._expand_all, kind="ghost",
                                    font=("Microsoft YaHei UI", 9), padx=10, pady=3)
        expand_btn.pack(side=tk.RIGHT, padx=(8, 0))
        self.delete_btn = wechat_button(actions, "删除选中", self._on_delete, kind="danger")
        self.delete_btn.config(state=tk.DISABLED)
        self.delete_btn.pack(side=tk.RIGHT)

        # 结果区(分组展示)
        result_card = Card(self.parent, padding=8)
        result_card.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)

        # 用 Treeview,带组头(用 ¶ 标识)
        cols = ("select", "path", "size")
        self.tree = ttk.Treeview(result_card.pad_frame, columns=cols, show="headings",
                                 style="WC.Treeview")
        self.tree.heading("select", text="选择")
        self.tree.heading("path", text="路径")
        self.tree.heading("size", text="大小")
        self.tree.column("select", width=60, anchor=tk.CENTER)
        self.tree.column("path", width=750, anchor=tk.W)
        self.tree.column("size", width=120, anchor=tk.E)
        self.tree.tag_configure("group", background=WC.GREEN_LIGHT,
                                foreground=WC.TEXT, font=("Microsoft YaHei UI", 10, "bold"))
        self.tree.tag_configure("file", background=WC.CARD)
        scroll = ttk.Scrollbar(result_card.pad_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<Button-3>", self._show_context_menu)
        self.context_menu = tk.Menu(self.tree, tearoff=0)
        self.context_menu.add_command(label="在资源管理器中打开", command=self._open_in_explorer)
        self.context_menu.add_command(label="复制路径", command=self._copy_path)

    def _browse(self):
        d = filedialog.askdirectory(title="选择扫描目录", initialdir=self.path_var.get())
        if d:
            self.path_var.set(d)

    def _on_click(self, event):
        item = self.tree.identify_row(event.y)
        col = self.tree.identify_column(event.x)
        if not item or col != "#1":
            return
        vals = self.tree.item(item, "values")
        if not vals or vals[0] == "■":  # 组头
            return
        path = vals[1]
        var = self.check_vars.get(path)
        if var is None:
            return
        var.set(1 - var.get())
        new_mark = "☑" if var.get() else "☐"
        self.tree.item(item, values=(new_mark, path, vals[2]))

    def _show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.context_menu.tk_popup(event.x_root, event.y_root)

    def _get_selected_path(self):
        sel = self.tree.selection()
        if not sel:
            return None
        vals = self.tree.item(sel[0])["values"]
        return vals[1] if len(vals) > 1 else None

    def _open_in_explorer(self):
        p = self._get_selected_path()
        if p and os.path.exists(p):
            subprocess.run(["explorer", "/select,", p])

    def _copy_path(self):
        p = self._get_selected_path()
        if p:
            self.parent.clipboard_clear()
            self.parent.clipboard_append(p)
            self.log(f"已复制: {p}", "ok")

    def _on_scan(self):
        if self.busy:
            return
        try:
            min_size_mb = int(self.min_size_var.get())
            path = self.path_var.get().strip()
        except ValueError:
            messagebox.showerror("错误", "最小大小必须是数字")
            return
        if not path or not Path(path).exists():
            messagebox.showerror("错误", f"目录不存在: {path}")
            return

        for item in self.tree.get_children():
            self.tree.delete(item)
        self.check_vars.clear()
        self.duplicates = []

        self.busy = True
        self.scan_btn.config(state=tk.DISABLED)
        self.cancel_btn.config(state=tk.NORMAL)
        self.delete_btn.config(state=tk.DISABLED)
        self.set_status(f"查找重复 {path} ...", 0)
        self.log(f"[重复] 开始: {path} (≥ {min_size_mb} MB)", "info")
        self.analyzer = Analyzer(
            log_callback=lambda *a, **kw: self.log(a[0] if a else ""),
            progress_callback=lambda *a, **kw: self.set_status(
                a[1] if len(a) > 1 else "", a[0] if a else 0
            ),
        )
        threading.Thread(
            target=self._scan_worker, args=(path, min_size_mb * 1024 * 1024),
            daemon=True
        ).start()

    def _scan_worker(self, path, min_size):
        try:
            results = self.analyzer.find_duplicates(path, min_size=min_size)
            self.duplicates = results
            # 按扩展名分组(每组是一个类别,内含若干重复组)
            from collections import defaultdict
            ext_groups = defaultdict(list)  # ext -> [group]
            for group in results:
                if not group:
                    continue
                # 取该组所有文件的扩展名(应该都一致,取第一个)
                ext = os.path.splitext(group[0]["path"])[1].lower() or "(无扩展名)"
                ext_groups[ext].append(group)

            # 渲染:按扩展名分类,每类下面再列重复组
            for ext, groups in sorted(ext_groups.items(), key=lambda x: -sum(
                g[0]["size"] * (len(g) - 1) for g in x[1]
            )):
                ext_waste = sum(g[0]["size"] * (len(g) - 1) for g in groups)
                ext_files = sum(len(g) for g in groups)
                # 类别头
                self.parent.after(0, lambda ext=ext, w=ext_waste, n=ext_files: self.tree.insert(
                    "", "end",
                    values=("▼", f"▸ {ext}  ·  {len(groups)} 组  ·  {ext_files} 个文件  ·  浪费 {human_size(w)}", ""),
                    tags=("group",), open=True
                ))
                for i, group in enumerate(groups, 1):
                    wasted = group[0]["size"] * (len(group) - 1)
                    header = f"  · 第 {i} 组({len(group)} 个,浪费 {human_size(wasted)})"
                    self.parent.after(0, lambda h=header: self.tree.insert(
                        "", "end", values=("■", h, ""), tags=("group",), open=True
                    ))
                    for f in group:
                        p = f["path"]
                        var = tk.IntVar(value=0)  # 默认不勾,让用户自己挑保留哪个
                        self.check_vars[p] = var
                        self.parent.after(0, lambda p=p, s=human_size(f["size"]): self.tree.insert(
                            "", "end", values=("☐", p, s), tags=("file",)
                        ))
            total_waste = sum(
                group[0]["size"] * (len(group) - 1) for group in results if group
            )
            self.parent.after(0, lambda: self.summary_lbl.config(
                text=f"共 {len(ext_groups)} 个类别 / {len(results)} 组,可节省 {human_size(total_waste)}"
            ))
            self.parent.after(0, lambda: self.delete_btn.config(state=tk.NORMAL))
            self.log(f"[重复] 完成:共 {len(results)} 组,按 {len(ext_groups)} 个扩展名分类", "ok")
        except Exception as e:
            self.log(f"[重复] 出错: {e}", "err")
            import traceback
            self.log(traceback.format_exc(), "err")
        finally:
            self.parent.after(0, self._scan_done)

    def _scan_done(self):
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.cancel_btn.config(state=tk.DISABLED)
        self.set_status("查找完成", 1.0)

    def _expand_all(self):
        """展开所有节点。"""
        def _open_all(item=""):
            self.tree.item(item, open=True)
            for child in self.tree.get_children(item):
                _open_all(child)
        _open_all()
        self.log("[重复] 已展开所有节点", "info")

    def _on_delete(self):
        if not self.duplicates:
            return
        # 收集选中的
        to_delete = []
        for path, var in self.check_vars.items():
            if var.get():
                to_delete.append(path)
        if not to_delete:
            messagebox.showwarning("提示", "请先勾选要删除的文件")
            return
        action = delete_action_text()
        if not messagebox.askyesno(
            "确认删除",
            f"将{action} {len(to_delete)} 个文件。\n\n"
            f"建议:每组至少保留 1 个文件!\n\n是否继续?"
        ):
            return
        stats = delete_paths(to_delete)
        ok = stats["ok"]
        failed_paths = stats["failed"]
        self.log(
            f"[删除] 完成: {action} {ok} 个,失败 {len(failed_paths)} 个"
            + (f",跳过(受保护) {stats['skipped']} 个" if stats["skipped"] else ""),
            "ok" if not failed_paths else "warn",
        )
        if failed_paths:
            preview = "\n".join(failed_paths[:5])
            more = f"\n...等 {len(failed_paths)} 个" if len(failed_paths) > 5 else ""
            self.log(f"[删除] 失败文件:\n{preview}{more}", "warn")
            messagebox.showwarning(
                "部分失败",
                f"已{action} {ok} 个,{len(failed_paths)} 个失败。\n"
                f"前几个失败路径:\n{preview}{more}",
            )
        else:
            messagebox.showinfo("完成", f"已{action} {ok} 个文件")

    def _on_cancel(self):
        if self.analyzer:
            self.analyzer.cancel()
        self.log("已请求取消,请稍候...", "warn")


# ====================== 主窗口 ======================


class MainWindow:
    def __init__(self):
        # 诊断:记录 GUI 启动各阶段(task-fix-gui-startup)
        _logger.info(
            "GUI 启动: Python=%s Platform=%s Admin=%s DPI=%s",
            sys.version.split()[0], sys.platform, is_admin(),
            # DPI awareness 已在 main() 入口设置;这里只读取
            "see main()",
        )
        try:
            self.root = tk.Tk()
        except Exception as e:
            # tk.Tk() 失败时记录详细信息(常见原因:高 DPI 未设置 / display 缺失 / Tcl/Tk DLL 缺失)
            _logger.error("tk.Tk() 初始化失败: %s\ntraceback=%s",
                          e, __import__("traceback").format_exc())
            raise
        try:
            self.root.title(f"{APP_NAME} V{APP_VERSION}")
            self.root.geometry("1100x780")
            self.root.minsize(1000, 680)
            self.root.configure(bg=WC.BG)
        except Exception as e:
            _logger.error("tk root 基本属性设置失败: %s", e)
            raise

        # 响应式布局(task-responsive-layout):
        # root 用 grid 4 行 — 标题(0 固定) / 顶部进度条(1 固定) / Notebook(2 weight=3) / 日志(3 weight=1)
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=0)  # 标题栏固定
        self.root.rowconfigure(1, weight=0)  # 顶部 task_progress 固定
        self.root.rowconfigure(2, weight=3)  # Notebook 主交互区
        self.root.rowconfigure(3, weight=0)  # 底部 log_panel(固定高度,不伸缩)
        self.root.rowconfigure(4, weight=0)  # 状态栏固定(task-fix-grid-pack-mix)

        make_styled_styles()
        ThemeManager.register(self._on_theme_change)

        # 顶部标题栏(row=0, sticky=EW 横向铺满)
        self._build_title()

        # 全局任务进度条(row=1, sticky=EW 横向铺满)
        self._build_top_progress()

        # 中间:Notebook(row=2, 主伸缩区, sticky=NSEW)
        self.notebook = ttk.Notebook(self.root, style="WC.TNotebook")
        self.notebook.grid(row=2, column=0, sticky="nsew", padx=12, pady=(4, 4))

        # 底部:日志 + 状态文字(row=3, sticky=NSEW)
        self._build_log_panel()

        # 底部:状态栏 — 创建 self.status_lbl(供 _set_status 使用)
        # task-fix-status-lbl 修复:之前 task-ui-adjust 合并 status_bar 进度条到顶部时,
        # 误删了 __init__ 中这一行调用,导致 CleanerTab._refresh_disk → _set_status 时
        # AttributeError: 'MainWindow' object has no attribute 'status_lbl'
        self._build_status_bar()

        # 4 个 tab
        self.tab_clean = CleanerTab(self.notebook, self._log, self._set_status)
        self.tab_big = BigFilesTab(self.notebook, self._log, self._set_status)
        self.tab_folder = FolderSizeTab(self.notebook, self._log, self._set_status)
        self.tab_dup = DuplicateTab(self.notebook, self._log, self._set_status)

        self.notebook.add(self.tab_clean.parent, text="🧹  垃圾清理")
        self.notebook.add(self.tab_big.parent, text="📦  大文件")
        self.notebook.add(self.tab_folder.parent, text="📂  文件夹大小")
        self.notebook.add(self.tab_dup.parent, text="🔁  重复文件")

        # 持久化主题选择
        self._load_theme_pref()

    def _build_log_panel(self):
        frm = tk.Frame(self.root, bg=WC.BG)
        # 响应式布局(task-responsive-layout):row=3, sticky=NSEW,跟随 root rowconfigure weight 伸缩
        frm.grid(row=3, column=0, sticky="nsew", padx=12, pady=(4, 12))
        self.log_frame = frm

        # 标题行:日志 + 级别过滤 + 清除
        title_row = tk.Frame(frm, bg=WC.BG)
        title_row.pack(fill=tk.X, pady=(0, 4))
        tk.Label(title_row, text="日志", font=("Microsoft YaHei UI", 10, "bold"),
                 bg=WC.BG, fg=WC.TEXT2).pack(side=tk.LEFT)
        # 级别过滤(中间)
        self.log_levels = {"info": tk.IntVar(value=1), "ok": tk.IntVar(value=1),
                           "warn": tk.IntVar(value=1), "err": tk.IntVar(value=1)}
        levels = tk.Frame(title_row, bg=WC.BG)
        levels.pack(side=tk.LEFT, padx=(20, 0))
        for label, lv, color in [
            ("信息", "info", WC.TEXT2),
            ("成功", "ok", WC.SUCCESS),
            ("警告", "warn", WC.ORANGE),
            ("错误", "err", WC.RED),
        ]:
            tk.Checkbutton(
                levels, text=label, variable=self.log_levels[lv],
                bg=WC.BG, fg=color,
                activebackground=WC.BG, activeforeground=color,
                selectcolor=WC.BG, font=("Microsoft YaHei UI", 9),
                relief="flat", bd=0, highlightthickness=0,
            ).pack(side=tk.LEFT, padx=2)
        clear_btn = wechat_button(title_row, "清除", self._clear_log, kind="ghost",
                                  font=("Microsoft YaHei UI", 9), padx=10, pady=2)
        clear_btn.pack(side=tk.RIGHT)

        # 日志框
        text_frame = tk.Frame(frm, bg=WC.BORDER_LIGHT)
        text_frame.pack(fill=tk.X)
        self.log_text = scrolledtext.ScrolledText(
            text_frame, bg=CURRENT_THEME.LOG_BG, fg=CURRENT_THEME.LOG_FG,
            font=("Consolas", 9), relief="flat", bd=0,
            insertbackground=CURRENT_THEME.LOG_FG, height=11, wrap=tk.WORD,
            highlightthickness=0
        )
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)
        self.log_text.config(state=tk.DISABLED)

        self._log(f"欢迎使用 {APP_NAME} V{APP_VERSION}")
        if is_admin():
            self._log("✓ 已以管理员身份运行", "ok")
        else:
            self._log("⚠ 非管理员,部分系统目录无法访问", "warn")

    def _load_theme_pref(self):
        """启动时读上次保存的主题。"""
        try:
            import json
            cfg = Path(os.environ.get("APPDATA", str(Path.home()))) / "C_Cleaner" / "config.json"
            if cfg.exists():
                data = json.loads(cfg.read_text(encoding="utf-8"))
                if data.get("theme") == "dark":
                    apply_theme(_DarkTheme)
                    self.theme_btn.config(text="☀️")
        except Exception:
            pass

    def _save_theme_pref(self, name: str):
        try:
            import json
            cfg_dir = Path(os.environ.get("APPDATA", str(Path.home()))) / "C_Cleaner"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            cfg = cfg_dir / "config.json"
            cfg.write_text(json.dumps({"theme": name}, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass

    def _on_theme_change(self):
        """主题切换广播:重建 ttk 样式 + 重画所有 widget。"""
        make_styled_styles()  # Treeview / Progressbar 颜色更新
        # 重画 root 和已知的 frame
        self.root.configure(bg=WC.BG)
        # 标题栏 / 状态栏 / 日志框 重新 config
        if hasattr(self, "title_frame"):
            for w in self.title_frame.winfo_children():
                self._recolor_widget(w)
            self.title_frame.configure(bg=WC.BG)
        if hasattr(self, "status_frame"):
            for w in self.status_frame.winfo_children():
                self._recolor_widget(w)
            self.status_frame.configure(bg=WC.BG)
        if hasattr(self, "log_frame"):
            for w in self.log_frame.winfo_children():
                self._recolor_widget(w)
            self.log_frame.configure(bg=WC.BG)
        # 日志框特殊处理
        if hasattr(self, "log_text"):
            self.log_text.configure(
                bg=CURRENT_THEME.LOG_BG, fg=CURRENT_THEME.LOG_FG,
                insertbackground=CURRENT_THEME.LOG_FG,
            )
        # 4 个 tab
        for tab in [self.tab_clean, self.tab_big, self.tab_folder, self.tab_dup]:
            tab._recolor()

    def _recolor_widget(self, w):
        """根据 widget 类型重设 bg/fg。简化处理:只对 Label/Frame/Button 生效。"""
        try:
            cls = w.winfo_class()
            if cls in ("Frame", "Labelframe"):
                # Frame 没记录"原始 bg",这里用 BG 兜底
                w.configure(bg=WC.BG)
            elif cls in ("Label", "Button", "Checkbutton", "Radiobutton"):
                # 读原始 fg(如可读),否则用 TEXT
                orig_fg = getattr(w, "_orig_fg", None)
                if orig_fg is None:
                    try:
                        orig_fg = w.cget("fg")
                        w._orig_fg = orig_fg
                    except Exception:
                        orig_fg = WC.TEXT
                # 简单规则:如果原 fg 偏灰,改成新的 TEXT2
                w.configure(bg=WC.BG, fg=orig_fg)
        except Exception:
            pass

    def _toggle_theme(self):
        if CURRENT_THEME is _LightTheme:
            apply_theme(_DarkTheme)
            self.theme_btn.config(text="☀️")
            self._save_theme_pref("dark")
        else:
            apply_theme(_LightTheme)
            self.theme_btn.config(text="🌙")
            self._save_theme_pref("light")

    def _build_title(self):
        frm = tk.Frame(self.root, bg=WC.BG)
        # 响应式布局:row=0, sticky=EW 横向铺满,高度由内容固定
        frm.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 4))
        self.title_frame = frm
        tk.Label(
            frm, text="🧹 " + APP_NAME,
            font=("Microsoft YaHei UI", 16, "bold"),
            bg=WC.BG, fg=WC.TEXT
        ).pack(side=tk.LEFT)
        tk.Label(
            frm, text=f"  V{APP_VERSION}",
            font=("Microsoft YaHei UI", 10),
            bg=WC.BG, fg=WC.TEXT3
        ).pack(side=tk.LEFT)
        tk.Label(
            frm, text="  · Win11 工具集",
            font=("Microsoft YaHei UI", 9),
            bg=WC.BG, fg=WC.TEXT3
        ).pack(side=tk.LEFT)
        # 右:主题按钮 + 管理员标识
        self.theme_btn = wechat_button(
            frm, "🌙", self._toggle_theme, kind="ghost",
            font=("Microsoft YaHei UI", 12), padx=8, pady=2,
        )
        self.theme_btn.pack(side=tk.RIGHT, padx=(0, 8))
        self.admin_lbl = tk.Label(
            frm,
            text="✓ 管理员" if is_admin() else "⚠ 非管理员",
            font=("Microsoft YaHei UI", 9),
            bg=WC.BG,
            fg=WC.GREEN if is_admin() else WC.ORANGE
        )
        self.admin_lbl.pack(side=tk.RIGHT)

    def _build_top_progress(self):
        """全局任务进度条(顶部,所有 Tab 共享)。

        UI 调整(task-ui-adjust):合并原 CleanerTab 顶部卡片右侧的"本次进度"
        和主窗口底部 status_bar 中的 progress / progress_pct(两者对 CleanerTab
        是重复信号),只保留这一处。所有 Tab 通过 set_status(percent) 都更新这里。
        """
        frm = tk.Frame(self.root, bg=WC.BG)
        # 响应式布局:row=1, sticky=EW 横向铺满,高度固定
        frm.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 4))
        self.top_progress_frame = frm
        tk.Label(frm, text="任务进度", font=("Microsoft YaHei UI", 9),
                 bg=WC.BG, fg=WC.TEXT2).pack(side=tk.LEFT)
        self.task_stage_lbl = tk.Label(
            frm, text="(空闲)",
            font=("Microsoft YaHei UI", 9),
            bg=WC.BG, fg=WC.TEXT3, anchor=tk.W,
        )
        self.task_stage_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(10, 8))
        self.task_progress_pct = tk.Label(
            frm, text="  0%  ",
            font=("Consolas", 10, "bold"),
            bg=WC.BG, fg=WC.GREEN, width=7, anchor=tk.E,
        )
        self.task_progress_pct.pack(side=tk.RIGHT, padx=(0, 6))
        self.task_progress = ttk.Progressbar(
            frm, maximum=100, value=0, mode="determinate",
            style="WC.Horizontal.TProgressbar", length=240,
        )
        self.task_progress.pack(side=tk.RIGHT)

    def _build_status_bar(self):
        """状态栏(底部,只剩 status_lbl)。

        UI 调整:删除原 self.progress / self.progress_pct(与顶部 task_progress
        对 CleanerTab 重复)。其他 Tab 通过 set_status 进度信息已统一在顶部显示。

        task-fix-grid-pack-mix:状态栏 frame 作为 self.root 的直接子控件,
        必须用 grid(与 title/top_progress/notebook/log_panel 一致),
        否则与 root 内已有的 grid 子控件混用 pack 会抛
        TclError: cannot use geometry manager pack inside . which already has slaves managed by grid
        """
        frm = tk.Frame(self.root, bg=WC.BG)
        frm.grid(row=4, column=0, sticky="ew", padx=12, pady=(0, 8))
        self.status_frame = frm
        self.status_lbl = tk.Label(
            frm, text="就绪",
            font=("Microsoft YaHei UI", 9),
            bg=WC.BG, fg=WC.TEXT2, anchor=tk.W
        )
        self.status_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

    def _log(self, msg: str, level: str = "info"):
        if not hasattr(self, "log_text"):
            return
        # 级别过滤
        lv = self.log_levels.get(level) if hasattr(self, "log_levels") else None
        if lv is not None and not lv.get():
            return
        self.log_text.config(state=tk.NORMAL)
        ts = datetime.now().strftime("%H:%M:%S")
        prefix = {"info": "  ", "ok": "✓ ", "warn": "! ", "err": "✗ "}.get(level, "  ")
        self.log_text.insert(tk.END, f"[{ts}] {prefix}{msg}\n")
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _clear_log(self):
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _set_status(self, msg: str, percent: float = None):
        self.status_lbl.config(text=msg)
        if percent is not None:
            pct = max(0, min(100, int(round(percent * 100))))
            # 顶部全局任务进度条(取代 CleanerTab 顶部 card 重复 + 底部 status_bar progress)
            self.task_progress["value"] = pct
            self.task_progress_pct.config(
                text=f"{pct:>3d}%",
                fg=WC.GREEN if pct < 100 else WC.BLUE,
            )
            if pct >= 100:
                stage = "✓ 完成"
            elif pct <= 0:
                stage = msg or "(准备)"
            else:
                stage = (msg or "进行中")[:30]
            self.task_stage_lbl.config(text=stage)
        elif hasattr(self, "task_stage_lbl"):
            self.task_stage_lbl.config(text=msg or "(空闲)")

    def run(self):
        self.root.mainloop()


# ====================== CLI / 入口 ======================


def _safe_input(prompt: str, default: str = "") -> str:
    """input() 的安全包装:无 stdin(GUI 子系统 / pipe 关闭)时返回 default,不抛 RuntimeError。

    PyInstaller --noconsole 打包后 sys.stdin=None,直接调 input() 会抛
    RuntimeError: input(): lost sys.stdin。这里捕获 EOFError / RuntimeError
    兜底,保证 CLI 在异常环境下也能稳定退出。
    """
    try:
        return input(prompt)
    except (RuntimeError, EOFError, KeyboardInterrupt):
        return default


def run_cli():
    """CLI 模式入口。所有 input() 调用通过 _safe_input 兜底,避免无 stdin 时崩溃。"""
    print(f"{APP_NAME} V{APP_VERSION} (CLI 模式)")
    print("=" * 60)
    info = get_disk_usage(_SYSTEM_DRIVE)
    print(f"{_SYSTEM_DRIVE} 盘: {human_size(info['used'])} / {human_size(info['total'])} ({info['percent']:.1f}%)")
    print("\n选项:1.清理  2.大文件  3.文件夹大小  4.重复文件  q.退出")
    choice = _safe_input("> ", "q").strip()
    if choice == "1":
        sc = Scanner(log_callback=lambda *a, **kw: print(*a))
        sc.scan_all()
        # 标准 §3.2.6:不再一键清全部 106 项(含 dism /resetbase 这类不可逆操作)。
        # 默认只清非高级项,高级项必须显式回答 y 才纳入,且仍要求管理员权限。
        include_adv = _safe_input(
            "\n是否包含高级系统操作(DISM / 休眠 / 卷影,默认否)? (y/N) > ", "n"
        ).strip().lower() == "y"
        sel_ids = [t["id"] for t in CLEAN_TARGETS
                   if include_adv or t["level"] != Level.ADVANCED]
        session = prepare_clean_session(
            sel_ids, allow_advanced=include_adv,
            log=lambda msg, *a, **kw: print(msg),
        )
        if not session.ok:
            print(f"[中止] {session.message}")
            return
        confirm = _safe_input(
            f"\n将清理 {len(session.targets)} 项,确认清理? (y/N) > ", "n"
        ).strip().lower()
        if confirm == "y":
            Cleaner(
                log_callback=lambda *a, **kw: print(*a),
                whitelist=session.whitelist,
                policy=session.policy,
            ).clean_all(session.ids)
    elif choice == "2":
        path = _safe_input("扫描目录 > ", ".").strip() or "."
        try:
            min_mb = int(_safe_input("最小 MB > ", "100").strip() or "100")
        except ValueError:
            min_mb = 100
        a = Analyzer(log_callback=lambda *a, **kw: print(*a))
        results = a.find_large_files(path, min_size=min_mb * 1024 * 1024, top_n=100)
        for r in results[:20]:
            print(f"  {human_size(r['size']):>10}  {r['path']}")
    elif choice == "3":
        path = _safe_input("扫描目录 > ", ".").strip() or "."
        a = Analyzer(log_callback=lambda *a, **kw: print(*a))
        results = a.find_large_dirs(path, top_n=50, max_depth=3)
        for r in results[:20]:
            print(f"  {human_size(r['size']):>10}  {r['path']}")
    elif choice == "4":
        path = _safe_input("扫描目录 > ", ".").strip() or "."
        try:
            min_mb = int(_safe_input("最小 MB > ", "1").strip() or "1")
        except ValueError:
            min_mb = 1
        a = Analyzer(log_callback=lambda *a, **kw: print(*a))
        results = a.find_duplicates(path, min_size=min_mb * 1024 * 1024)
        for i, group in enumerate(results, 1):
            print(f"\n组 {i} ({len(group)} 个,大小 {human_size(group[0]['size'])}):")
            for f in group:
                print(f"  {f['path']}")
    # 'q' 或无效输入:静默退出,避免在无 stdin 时循环卡住


# ====================== 无 GUI 脚本化模式 ======================
# 2026-10-22 实战补充:当时的清理是「无头脚本」跑完的,GUI 用不上。
# 所以补一个可脚本化的命令行模式,给定时任务 / agent / 批处理用。
#
#   python cleaner.py --profile                 打印本机档案
#   python cleaner.py --scan                    只扫描,输出可清理清单
#   python cleaner.py --scan --level local      只扫本机专属项
#   python cleaner.py --clean --level local --yes   直接清理(免确认)
#   python cleaner.py --clean --ids a,b,c       按 id 清理
#   python cleaner.py --scan --json             机器可读输出
#
# 关键:无头模式**不强制管理员**。用户级缓存清理不需要提权,
# 2026-10-22 那次 52 GB 的用户级清理就是在非管理员会话里跑完的。
# 只有 advanced 档(WinSxS / 组件存储)才需要提权。

def _headless_targets(ids_arg: str, level_arg: str) -> list:
    """按 --ids / --level 选出要处理的 target 列表。"""
    if ids_arg:
        want = {x.strip() for x in ids_arg.split(",") if x.strip()}
        return [t for t in CLEAN_TARGETS if t["id"] in want]
    if level_arg and level_arg != "all":
        lv = Level(level_arg) if level_arg in {x.value for x in Level} else None
        if lv is None:
            raise ValueError(f"未知档位: {level_arg}")
        return [t for t in CLEAN_TARGETS if t["level"] == lv]
    return list(CLEAN_TARGETS)


def _print_profile(as_json: bool = False) -> None:
    """打印本机档案信息。"""
    info = _mp.detect_machine()
    if as_json:
        print(json.dumps({
            "machine": info,
            "profile_version": _mp.PROFILE_VERSION,
            "built": _mp.PROFILE_BUILT,
            "note": _mp.PROFILE_NOTE,
            "protect_prefixes": _mp.protect_prefixes(),
            "protect_prefixes_raw": _mp.PROTECT_PREFIXES if hasattr(_mp, "PROTECT_PREFIXES") else [],
            "allowlist": _mp.allowlist_paths(),
            "machine_target_count": len(MACHINE_TARGET_IDS),
            "is_admin": is_admin(),
        }, ensure_ascii=False, indent=2))
        return
    print("=" * 64)
    print(f"  {APP_NAME} V{APP_VERSION} —— 规则档案")
    print("=" * 64)
    print(f"  主机     : {info.get('hostname')}  用户: {info.get('username')}")
    print(f"  档案版本 : {_mp.PROFILE_VERSION}  (构建于 {_mp.PROFILE_BUILT})")
    print(f"  管理员   : {'是' if is_admin() else '否(仅用户级清理可用)'}")
    print(f"  档案匹配 : {'✓ 是这台机器' if info.get('matched') else '✗ 可能不是这台机器'}")
    print(f"  已识别应用: {', '.join(info.get('detected_apps') or []) or '(无)'}")
    print(f"  本机优化清理项: {len(MACHINE_TARGET_IDS)} 个")
    print(f"\n  说明: {_mp.PROFILE_NOTE}")
    if profile_conservative():
        print(f"  ⚠ 保守模式:{profile_note()}")
        diag = profile_diagnostic()
        if diag:
            print("  诊断:")
            for line in diag.splitlines()[:8]:
                print(f"    {line}")
    # 打印**展开后**的路径(规则里写的是 %APPDATA% 这类变量,不是给用户看的最终路径)
    print(f"\n  保护路径前缀 ({len(_mp.protect_prefixes())} 条,一律不动):")
    for p in _mp.protect_prefixes()[:20]:
        print(f"    - {p}")
    if hasattr(_mp, "unresolved_prefixes"):
        unresolved = _mp.unresolved_prefixes()
        if unresolved:
            print(f"  注意: {len(unresolved)} 条前缀的变量在本机解析不出来,"
                  "按「宁可保护不删」处理:")
            for p in unresolved[:5]:
                print(f"    ! {p}")
    print(f"\n  精确豁免 ({len(_mp.allowlist_paths())} 条,位于受保护目录下但允许删除):")
    for p in _mp.allowlist_paths()[:20]:
        print(f"    + {p}")
    print("=" * 64)


def _headless_redirect_stdout():
    """无头模式在 noconsole 打包版里的输出兜底。

    打包后的 exe 是 console=False,此时 sys.stdout 是 None,
    直接 print 会抛 AttributeError。这里把 stdout 重定向到
    %APPDATA%\\GreenCleaner\\headless-<时间戳>.txt,让双击 exe 也能拿到报告。

    返回 (恢复函数, 输出文件路径);非 frozen 场景返回 (None, None)。
    """
    if not getattr(sys, "frozen", False) or sys.stdout is not None:
        return None, None
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = _APP_DIR / f"headless-{stamp}.txt"
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        fh = open(out, "w", encoding="utf-8")
    except Exception:
        return None, None

    def _restore():
        try:
            fh.close()
        except Exception:
            pass
        sys.stdout = sys.__stdout__

    sys.stdout = fh
    return _restore, out


def run_headless(argv: list) -> int:
    """无头模式入口。返回退出码(0 成功)。"""
    _restore, _out_file = _headless_redirect_stdout()
    try:
        return _run_headless_inner(argv, "--json" in argv)
    finally:
        if _restore:
            _restore()
            if TK_AVAILABLE and "--json" not in argv:
                try:
                    import tkinter as tk
                    from tkinter import messagebox
                    root = tk.Tk()
                    root.withdraw()
                    messagebox.showinfo(
                        "文件管理大师",
                        f"无头模式已完成。\n报告已保存到:\n{_out_file}",
                    )
                    root.destroy()
                except Exception:
                    pass


def _print_usage():
    """无头模式用法(新增参数集中在这里,避免两处文案漂移)。"""
    print("用法: cleaner.py [--profile] [--scan] [--clean] "
          "[--level safe|local|caution|advanced|all] [--ids a,b] "
          "[--drive D] [--policy recycle|purge] [--allow-advanced] "
          "[--dry-run] [--json] [--yes]")


def _level_text(target) -> str:
    """取 target 的档位文本(兼容 CleanTarget 的 Level 与测试用的裸 dict)。"""
    value = target["level"]
    return getattr(value, "value", value)


def _would_delete_items(scanner_results: dict, targets: list) -> tuple:
    """把扫描结果整理成「将要删除的清单」(dry-run 专用,不做任何删除)。"""
    items = []
    total_bytes = 0
    commands = []
    for t in targets:
        r = scanner_results.get(t["id"], {}) or {}
        kind = t.get("kind", "files")
        action = "run_command" if kind == "command" else "delete"
        items.append({
            "id": t["id"], "name": t["name"], "level": _level_text(t),
            "kind": kind, "action": action,
            "size": r.get("size", 0), "files": r.get("files", 0),
            "paths": list(r.get("paths") or []),
        })
        if action == "run_command":
            commands.append(t["id"])
        else:
            total_bytes += r.get("size", 0) or 0
    return items, total_bytes, commands


def _run_headless_inner(argv: list, as_json: bool) -> int:
    def arg(name, default=None):
        if name in argv:
            i = argv.index(name)
            if i + 1 < len(argv):
                return argv[i + 1]
        return default

    if "--profile" in argv:
        _print_profile(as_json)
        return 0

    want_clean = "--clean" in argv
    want_scan = "--scan" in argv or want_clean
    if not want_scan:
        _print_profile(False)
        print()
        _print_usage()
        return 0

    dry_run = "--dry-run" in argv
    allow_advanced = "--allow-advanced" in argv
    policy_arg = str(arg("--policy", DELETE_MODE_TRASH)).strip().lower()
    if policy_arg not in DELETE_MODES:
        print(f"错误: 未知 --policy 值: {policy_arg}"
              f"(可选 {', '.join(DELETE_MODES)})")
        _print_usage()
        return 2

    drive = normalize_drive(arg("--drive", "")) if "--drive" in argv else None

    try:
        targets = _headless_targets(arg("--ids", ""), arg("--level", "all"))
    except ValueError as e:
        print(f"错误: {e}")
        return 2
    if not targets:
        print("没有匹配到任何清理项")
        return 2

    def _log(*a, **kw):
        if not as_json:
            print(*a, **kw)

    def _say(msg):
        if not as_json:
            print(msg)

    # 会话装配与 GUI 完全同源:白名单加载、目标级筛选、高级项门禁、还原点。
    # 纯扫描不设门禁(只看不删),--clean 才按 --allow-advanced 判定。
    session = prepare_clean_session(
        [t["id"] for t in targets],
        drive=drive,
        policy=policy_arg,
        allow_advanced=(allow_advanced if want_clean else True),
        dry_run=(dry_run or not want_clean),
        log=_say,
    )
    if not session.ok:
        if as_json:
            print(json.dumps({"error": session.message}, ensure_ascii=False))
        else:
            print(f"错误: {session.message}")
            if "高级" in session.message:
                _print_usage()
        return 2

    sc = Scanner(log_callback=_log, drive=drive)
    sc.scan_all(session.ids)

    target_drive = drive or _SYSTEM_DRIVE
    total = sum(r.get("size", 0) for r in sc.results.values())
    skipped_admin = [s["id"] for s in session.skipped
                     if s["reason"].startswith("需要管理员权限")]

    payload = {
        "disk": get_disk_usage(target_drive),
        "drive": target_drive,
        "total_cleanable": total,
        "policy": session.policy,
        "dry_run": bool(dry_run),
        "allow_advanced": bool(allow_advanced),
        "skipped_admin_only": skipped_admin,
        "skipped": list(session.skipped),
        "results": {
            tid: {
                "name": next((t["name"] for t in session.targets if t["id"] == tid), tid),
                "level": next((_level_text(t) for t in session.targets
                               if t["id"] == tid), ""),
                "source": next((t.get("source", "builtin") for t in session.targets
                                if t["id"] == tid), "builtin"),
                "size": r.get("size", 0),
                "files": r.get("files", 0),
                "exists": r.get("exists", False),
            }
            for tid, r in sc.results.items()
        },
    }

    if not want_clean and not as_json:
        print("\n" + "=" * 64)
        print(f"  目标磁盘: {target_drive} 盘")
        print(f"  可清理合计: {human_size(total)}")
        print("=" * 64)
        for tid, r in sorted(sc.results.items(), key=lambda kv: -kv[1].get("size", 0)):
            if r.get("size", 0) <= 0:
                continue
            t = next((x for x in session.targets if x["id"] == tid), None)
            name = t["name"] if t else tid
            lv = _level_text(t) if t else ""
            mark = "★" if (t and t.get("source") == "machine") else " "
            print(f"  {mark} {name:<28} {human_size(r['size']):>10}  [{lv}]")
        print("=" * 64)
        return 0

    if dry_run:
        would, would_bytes, commands = _would_delete_items(sc.results, session.targets)
        payload["would_delete"] = would
        payload["would_delete_bytes"] = would_bytes
        payload["would_run_commands"] = commands
        if as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        print("\n" + "=" * 64)
        print("  演练模式(--dry-run):不会删除任何文件")
        print(f"  目标磁盘: {target_drive} 盘")
        print(f"  删除方式: {delete_action_text(session.policy)}")
        print("=" * 64)
        for item in would:
            if item["size"] <= 0 and item["action"] == "delete":
                continue
            tag = "⚙ 将执行命令" if item["action"] == "run_command" else "将删除"
            print(f"  {item['name']:<28} {human_size(item['size']):>10}  "
                  f"{tag}  [{item['level']}]")
        print("=" * 64)
        print(f"  合计将删除: {human_size(would_bytes)}")
        if commands:
            print(f"  另将执行 {len(commands)} 个系统命令: {', '.join(commands)}")
        return 0

    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        if not want_clean:
            return 0

    if "--yes" not in argv:
        if session.policy == DELETE_MODE_PERMANENT:
            _say(f"\n⚠ 删除方式:{delete_action_text(session.policy)}")
        ans = _safe_input("\n确认清理? (y/N) > ", "n").strip().lower()
        if ans != "y":
            print("已取消")
            return 0
    elif session.policy == DELETE_MODE_PERMANENT:
        _say(f"⚠ 永久删除:本次删除不可恢复({len(session.ids)} 项)")

    before = get_disk_usage(target_drive)["free"]
    cl = Cleaner(log_callback=_log, drive=drive,
                 whitelist=session.whitelist, policy=session.policy)
    stats = cl.clean_all(session.ids)
    after = get_disk_usage(target_drive)["free"]
    if as_json:
        print(json.dumps({"clean": stats, "policy": session.policy,
                          "free_before": before, "free_after": after},
                         ensure_ascii=False, indent=2))
    else:
        print(f"\n完成:释放 {human_size(stats.get('freed', 0))},"
              f"{target_drive} 盘可用 {human_size(before)} → {human_size(after)}")
        if stats.get("errors"):
            print(f"⚠ 有 {stats['errors']} 处失败(通常是文件被占用,关闭对应程序后重跑即可)")
    return 0


def _has_stdin() -> bool:
    """检测 stdin 是否可用(非 None 且可读)。

    PyInstaller --noconsole 打包后 sys.stdin=None;某些受限环境下 sys.stdin
    存在但 isatty() 返回 False。两种情况都视为不可用。
    """
    try:
        if sys.stdin is None:
            return False
        # 某些环境 stdin 是 None-like 对象,isatty() 不存在
        if not hasattr(sys.stdin, "isatty"):
            return False
        return True
    except Exception:
        return False


def _stdout_usable() -> bool:
    """判断 sys.stdout 能否安全 print。

    PyInstaller console=False 打包后 sys.stdout 是 None(或已被关闭的流),
    此时任何 print 都会抛 AttributeError / ValueError,并在 GUI 起来之前
    把进程静默结束(表现为双击无反应)。
    """
    s = getattr(sys, "stdout", None)
    if s is None:
        return False
    try:
        s.write("")
        return True
    except Exception:
        return False


def _safe_print(*args, **kwargs) -> None:
    """有可用 stdout 才打印,永不抛。GUI 版双击启动时 stdout 不可用。

    启动路径(main() 里在 GUI 创建之前的提示)必须走这里:裸 print 在
    windowed exe 下会直接终止进程,窗口一次都建不出来。
    """
    if not _stdout_usable():
        try:
            _logger.info(" ".join(str(a) for a in args))
        except Exception:
            pass
        return
    try:
        print(*args, **kwargs)
    except Exception:
        # UnicodeEncodeError(gbk 控制台无法编码 ✓/ℹ 等字符)也不能中断启动
        try:
            _logger.warning("print 失败: %s", args[:1])
        except Exception:
            pass


# ---- PyInstaller Tcl/Tk 数据兜底(v3.3.2 修复 GUI 启动 Tcl_InitError)----
def _fix_tcl_tk_paths_for_pyinstaller():
    """PyInstaller --onefile 打包后 sys._MEIPASS 是临时解压目录;
    Tcl/Tk 需要 init.tcl / tk.tcl 路径,默认查找失败会 Tcl_InitError。
    在 main() 最开头调用,提前设好 TCL_LIBRARY / TK_LIBRARY 环境变量。
    """
    if not (getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS')):
        return
    base = sys._MEIPASS
    for sub, envname in [('tcl', 'TCL_LIBRARY'), ('tk', 'TK_LIBRARY')]:
        p = os.path.join(base, sub)
        if os.path.isdir(p) and not os.environ.get(envname):
            os.environ[envname] = p


def main():
    _fix_tcl_tk_paths_for_pyinstaller()
    # 入口最优先:Win10/11 高 DPI 适配(tkinter 不显式设置会糊甚至崩溃)
    if not set_dpi_awareness():
        _logger.warning("DPI awareness 设置失败,继续")

    # 无 GUI 脚本化模式:优先于管理员检查。
    # 用户级缓存清理不需要提权(2026-10-22 的 52 GB 用户级清理就是这么跑的),
    # 只有 advanced 档(WinSxS / 组件存储)才需要提权。
    if profile_conservative():
        msg = profile_note()
        diag = profile_diagnostic()
        _logger.warning("保护档案未加载:%s 诊断:%s", msg, diag or "无")
        # 关键:启动路径必须走 _safe_print —— console=False 打包版 stdout 不可用,
        # 裸 print 会抛异常,在 GUI 创建之前就把进程静默结束。
        _safe_print("=" * 60)
        _safe_print("  ⚠ 本机保护档案未加载,已进入保守模式")
        _safe_print("    所有删除都会被拒绝,高级系统操作已禁用")
        _safe_print(f"    {msg}")
        if diag:
            # 校验报错里带条目编号,必须让用户/日志看得到
            for line in diag.splitlines()[:8]:
                _safe_print(f"    诊断: {line}")
        _safe_print("=" * 60)

    _HEADLESS_FLAGS = ("--profile", "--scan", "--clean", "--headless")
    if any(f in sys.argv for f in _HEADLESS_FLAGS):
        try:
            rc = run_headless([a for a in sys.argv[1:] if not a.startswith("--cli")])
        except KeyboardInterrupt:
            rc = 130
        sys.exit(rc)

    if not is_admin():
        # 不再强制提权(exe 的 uac_admin=False),普通权限也能清理全部用户级缓存。
        # 这里只提示高级档受限,不再拦截 GUI 启动。
        _safe_print("=" * 60)
        _safe_print("  ℹ 当前不是管理员权限")
        _safe_print("  用户级清理(临时文件 / 浏览器缓存 / 开发工具缓存)可正常执行")
        _safe_print("  高级系统操作(组件存储 / 关闭休眠 / 卷影副本)需右键「以管理员身份运行」")
        _safe_print("=" * 60)
        if "--cli" in sys.argv:
            # 双保险:即使显式 --cli,无 stdin 时也不调用 input()
            if _has_stdin():
                _safe_input("按回车退出...", "")
            return

    if _tk_present() and "--cli" not in sys.argv:
        # 新版 UI 骨架(侧边栏 + 页面栈),业务逻辑仍由本模块提供。
        # 传入当前模块对象,避免 ui 反向 import 导致重复加载。
        try:
            from ui.app import MainWindow as NewMainWindow
            NewMainWindow(core=sys.modules[__name__]).run()
            return
        except Exception as e:
            import traceback as _tb
            _logger.error("新版 UI 启动失败,回退旧界面:\n%s", _tb.format_exc())
            _safe_print(f"新版 UI 启动失败: {e},回退旧界面")
        try:
            MainWindow().run()
            return
        except Exception as e:
            # 完整 traceback 写 logger,便于排查 .exe 启动失败根因
            import traceback as _tb
            tb_text = _tb.format_exc()
            _safe_print(f"GUI 启动失败: {e},回退 CLI")
            _logger.error("GUI 启动失败:\n%s", tb_text)

    # 兜底:CLI 模式要求 stdin 可用;不可用时直接退出(避免 input() 抛 RuntimeError)
    if not _has_stdin():
        _safe_print("[CLI] 无可用 stdin(可能是 GUI 子系统打包或受限环境),改弹窗提示后退出。")
        _logger.error("CLI 模式无 stdin 可用,退出码 1")
        if _tk_present():
            try:
                import tkinter as tk
                from tkinter import messagebox
                root = tk.Tk()
                root.withdraw()
                # 收集诊断信息
                diag = []
                diag.append(f"Python: {sys.version.split()[0]} ({sys.platform})")
                diag.append(f"Admin: {is_admin()}")
                diag.append(f"DPI set: 尝试过(见 logger)")
                _last_tb = _logger.handlers[0].baseFilename if _logger.handlers else "(no log)"
                diag.append(f"日志: {_last_tb}")
                diag_text = "\n".join(diag)
                messagebox.showerror(
                    f"{APP_NAME} V{APP_VERSION}",
                    "CLI 模式无可用 stdin,且 GUI 也无法启动。\n\n"
                    "排查建议:\n"
                    "1. 右键 [运行.bat] → [以管理员身份运行] 重试\n"
                    "2. 检查 %APPDATA%\\GreenCleaner\\green_cleaner.log 看 GUI 启动失败 traceback\n"
                    "3. 重新安装或检查 Windows Visual C++ 运行库\n\n"
                    f"环境信息:\n{diag_text}",
                )
                root.destroy()
            except Exception as ex:
                _logger.error("兜底弹窗失败: %s", ex)
        sys.exit(1)
    run_cli()


if __name__ == "__main__":
    main()
