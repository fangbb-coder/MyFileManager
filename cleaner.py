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

import sys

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
from engine.cli import (  # noqa: F401  兼容再导出
    _safe_input, run_cli, _headless_targets, _print_profile,
    _headless_redirect_stdout, run_headless, _print_usage, _level_text,
    _would_delete_items, _run_headless_inner, _has_stdin, _stdout_usable,
    _safe_print, _fix_tcl_tk_paths_for_pyinstaller,
)


from engine import cli as engine_cli  # noqa: F401  (无头报告提示钩子)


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


def _notify_headless_report(path: str) -> None:
    """无头模式报告落盘后的提示框(Ui 钩子,仅经 cleaner.py 启动时生效)。"""
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk()
    root.withdraw()
    messagebox.showinfo(
        APP_NAME,
        f"无头模式已完成。\n报告已保存到:\n{path}",
    )
    root.destroy()


if _tk_present():
    engine_cli._report_notifier = _notify_headless_report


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
            from ui.legacy_app import MainWindow as LegacyMainWindow
            LegacyMainWindow().run()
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
