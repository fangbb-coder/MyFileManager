"""
engine —— 文件管理大师的引擎层(零 GUI 依赖)
==========================================

设计目标(审查报告 P1-5):
    `import engine` 必须在**没有任何 tkinter** 的解释器上成功,这样引擎可以
    在 CI / Linux / 无头服务器上被引用、被单元测试。

依赖方向(单向,无循环):
    constants ← profile ← targets ← disk ← fs_ops ← winapi ← scanner
              ← cleaner ← analyzer ← session ← cli

本包只做「搬迁」:每个符号都与 cleaner.py 中的同名对象行为等价,
差异点逐条记录在各自模块的 docstring 里。cleaner.py 保留为兼容壳,
从本包导入同名符号,旧调用方(ui/、tests/)零改动。
"""

from engine.analyzer import Analyzer
from engine.cleaner import Cleaner, delete_path
from engine.cli import (
    _has_stdin, _headless_redirect_stdout, _headless_targets, _print_profile,
    _report_notifier, _run_headless_inner, _safe_input, run_cli, run_headless,
)
from engine.constants import (
    APP_NAME, APP_VERSION, DEFAULT_WHITELIST, _APP_DIR, _LOG_FILE, _logger,
    get_logger,
)
from engine.disk import (
    expand_glob, expand_path, get_disk_usage, human_size, list_drives,
    normalize_drive, remap_drive_path,
)
from engine.fs_ops import (
    _delete_collected, _dir_size_quiet, _is_reparse_dir, _policy_value,
    _remove_files_concurrent, _scan_for_deletion, _should_skip_dir, _SKIP_DIRS,
    calculate_dir_size, safe_remove_dir, safe_remove_file, scandir_files,
    scandir_files_parallel,
)
from engine.profile import _mp
from engine.scanner import (
    _discover_cache_dirs, _estimate_command_target, _register_cleanmgr_categories,
    _run_command_target, _scan_app_cache, _scan_keep_newest, _scan_wild_temp,
    _target_is_system_only, _version_key, _COMMAND_TIMEOUTS, _WHITELIST_FILE,
    Scanner, is_protected_path, is_whitelisted, load_whitelist,
    locked_app_hint, sanitize_path_prefixes, save_whitelist, should_clean,
)
from engine.session import prepare_session
from engine.targets import (
    _ALL_SPECS, _CLEAN_TARGET_SPECS, _SYSTEM_DRIVE, AllowedCommand, CleanTarget,
    CLEAN_TARGETS, DELETE_POLICY, DELETE_POLICY_DEFAULT, DELETE_POLICY_HINT,
    DeletePolicy, Kind, Level, MACHINE_TARGET_IDS, PROTECTED_NAMES,
    all_targets_valid, build_allowed_command, check_target_registry,
    get_delete_policy, set_delete_policy,
)
from engine.winapi import (
    _FOF_ALLOWUNDO, _FOF_NOCONFIRMATION, _FOF_NOERRORUI, _FOF_SILENT,
    _FOF_WANTNUKEWARNING, _FO_DELETE, _SHFILEOPSTRUCTW, create_restore_point,
    empty_recycle_bin, get_recycle_bin_size, is_admin, move_to_recycle_bin,
    move_to_recycle_bin_batch, set_dpi_awareness,
)

__all__ = [
    # constants
    "APP_NAME", "APP_VERSION", "DEFAULT_WHITELIST", "_APP_DIR", "_LOG_FILE",
    "_logger", "get_logger",
    # profile
    "_mp",
    # targets
    "AllowedCommand", "CleanTarget", "CLEAN_TARGETS", "Kind", "Level",
    "DeletePolicy", "DELETE_POLICY", "DELETE_POLICY_DEFAULT", "DELETE_POLICY_HINT",
    "set_delete_policy", "get_delete_policy", "MACHINE_TARGET_IDS",
    "PROTECTED_NAMES", "all_targets_valid", "check_target_registry",
    "build_allowed_command", "_ALL_SPECS", "_CLEAN_TARGET_SPECS", "_SYSTEM_DRIVE",
    # disk
    "expand_glob", "expand_path", "get_disk_usage", "human_size", "list_drives",
    "normalize_drive", "remap_drive_path",
    # fs_ops
    "calculate_dir_size", "safe_remove_dir", "safe_remove_file",
    "scandir_files", "scandir_files_parallel", "_scan_for_deletion",
    "_remove_files_concurrent", "_delete_collected", "_should_skip_dir",
    "_is_reparse_dir", "_policy_value", "_dir_size_quiet", "_SKIP_DIRS",
    # winapi
    "create_restore_point", "empty_recycle_bin", "get_recycle_bin_size",
    "is_admin", "move_to_recycle_bin", "move_to_recycle_bin_batch",
    "set_dpi_awareness", "_SHFILEOPSTRUCTW",
    "_FO_DELETE", "_FOF_ALLOWUNDO", "_FOF_SILENT", "_FOF_NOCONFIRMATION",
    "_FOF_NOERRORUI", "_FOF_WANTNUKEWARNING",
    # scanner
    "Scanner", "is_protected_path", "is_whitelisted", "should_clean",
    "load_whitelist", "locked_app_hint", "sanitize_path_prefixes",
    "save_whitelist", "_discover_cache_dirs", "_estimate_command_target",
    "_register_cleanmgr_categories", "_run_command_target", "_scan_app_cache",
    "_scan_keep_newest", "_scan_wild_temp", "_target_is_system_only",
    "_version_key", "_COMMAND_TIMEOUTS", "_WHITELIST_FILE",
    # cleaner / analyzer
    "Cleaner", "Analyzer", "delete_path",
    # session
    "prepare_session",
    # cli
    "run_cli", "run_headless", "_run_headless_inner", "_headless_targets",
    "_print_profile", "_headless_redirect_stdout", "_safe_input", "_has_stdin",
    "_report_notifier",
]
