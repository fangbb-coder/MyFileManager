"""
engine —— 文件管理大师的引擎层(零 GUI 依赖)
==========================================

`import engine` 必须在没有任何 tkinter 的解释器上成功,因此本包
任何模块都不得 import tkinter(也不得 import ui.*)。

依赖方向(单向,无环):
    targets ← winapi ← fs_ops ← scanner ← cleaner / analyzer
            ← session ← cli

本包只做「搬迁」:每个符号都与 cleaner.py 中同名对象行为等价,
差异点记录在各模块 docstring 里。cleaner.py 保留为兼容壳,
从本包导入同名符号,旧调用方(ui/、tests/)零改动。
"""

from engine.targets import (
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
from engine.winapi import (
    is_admin, set_dpi_awareness, list_drives, get_disk_usage, create_restore_point,
    empty_recycle_bin, _SHFILEOPSTRUCTW, _FO_DELETE, _FOF_ALLOWUNDO, _FOF_SILENT,
    _FOF_NOCONFIRMATION, _FOF_NOERRORUI, _FOF_WANTNUKEWARNING, move_to_recycle_bin,
    move_to_recycle_bin_batch,
)
from engine.fs_ops import (
    remap_drive_path, expand_path, expand_glob, human_size, safe_remove_file,
    atomic_copy, _remove_files_concurrent, _delete_collected, safe_remove_dir,
    calculate_dir_size, _SKIP_DIRS, _should_skip_dir, scandir_files,
    scandir_files_parallel, _scan_for_deletion, _path_size, _tree_stats,
    _protected_children, _prune_empty_dirs, _recycle_tree, _purge_tree, delete_one,
    delete_many, _merge_delete_stats, delete_path, delete_paths,
)
from engine.scanner import (
    _scan_wild_temp, _version_key, _discover_cache_dirs, _scan_app_cache,
    _scan_keep_newest, _target_is_system_only, _estimate_command_target,
    _COMMAND_TIMEOUTS, _register_cleanmgr_categories, _run_command_target, Scanner,
)
from engine.session import (
    _resolve_level, CleanSession, _describe_skipped, prepare_clean_session,
)
from engine.cleaner import (
    Cleaner,
)
from engine.analyzer import (
    Analyzer,
)
from engine.cli import (
    _safe_input, run_cli, _headless_targets, _print_profile,
    _headless_redirect_stdout, run_headless, _print_usage, _level_text,
    _would_delete_items, _run_headless_inner, _has_stdin, _stdout_usable,
    _safe_print, _fix_tcl_tk_paths_for_pyinstaller,
)

__all__ = [
    "APP_NAME", "APP_VERSION", "AllowedCommand", "Analyzer", "CLEAN_TARGETS",
    "CleanSession", "CleanTarget", "Cleaner", "DEFAULT_WHITELIST", "DELETE_MODES",
    "DELETE_MODE_PERMANENT", "DELETE_MODE_TRASH", "DeleteContext", "DeletePolicy",
    "DeleteResult", "Kind", "Level", "MACHINE_TARGET_IDS", "PROTECTED_NAMES",
    "Scanner", "_ALL_SPECS", "_APP_DIR", "_CLEAN_TARGET_SPECS",
    "_COMMAND_TIMEOUTS", "_DELETE_MODE", "_DEVICE_PREFIXES", "_FALLBACK_VARS",
    "_FOF_ALLOWUNDO", "_FOF_NOCONFIRMATION", "_FOF_NOERRORUI", "_FOF_SILENT",
    "_FOF_WANTNUKEWARNING", "_FO_DELETE", "_LOG_FILE", "_NullProfile",
    "_PROFILE_IMPORT_ERROR", "_PROFILE_LOAD_STATE", "_PROTECT_SKIP_REASONS",
    "_SHFILEOPSTRUCTW", "_SKIP_DIRS", "_SYSTEM_CLEANUP_ALLOW", "_SYSTEM_DIR_NAMES",
    "_SYSTEM_DRIVE", "_SYSTEM_SUBTREE_NAMES", "_TRASH_WARNED", "_WHITELIST_CACHE",
    "_WHITELIST_FILE", "_cached_whitelist", "_delete_collected",
    "_describe_skipped", "_discover_cache_dirs", "_entry_whitelist",
    "_estimate_command_target", "_expand_with_fallback",
    "_fix_tcl_tk_paths_for_pyinstaller", "_hard_block_reason", "_has_stdin",
    "_headless_redirect_stdout", "_headless_targets", "_is_system_cleanup_target",
    "_level_text", "_logger", "_long_path", "_merge_delete_stats",
    "_migrate_legacy_appdata", "_mp", "_norm_key", "_note_trash_unavailable",
    "_path_size", "_print_profile", "_print_usage", "_protected_children",
    "_prune_empty_dirs", "_purge_tree", "_recycle_tree",
    "_register_cleanmgr_categories", "_remove_files_concurrent", "_resolve_level",
    "_resolve_policy", "_run_command_target", "_run_headless_inner", "_safe_input",
    "_safe_print", "_scan_app_cache", "_scan_for_deletion", "_scan_keep_newest",
    "_scan_wild_temp", "_should_skip_dir", "_stdout_usable",
    "_strip_component_pads", "_strip_device_prefix", "_system_cleanup_allow_keys",
    "_system_dir_keys", "_target_is_system_only", "_tree_stats", "_version_key",
    "_would_delete_items", "all_targets_valid", "atomic_copy",
    "build_allowed_command", "calculate_dir_size", "create_restore_point",
    "delete_action_text", "delete_block_reason", "delete_many", "delete_one",
    "delete_path", "delete_paths", "empty_recycle_bin", "expand_glob",
    "expand_path", "get_delete_mode", "get_disk_usage", "get_logger", "human_size",
    "is_admin", "is_protected_path", "is_whitelisted", "list_drives",
    "load_whitelist", "locked_app_hint", "move_to_recycle_bin",
    "move_to_recycle_bin_batch", "normalize_drive", "prepare_clean_session",
    "profile_conservative", "profile_diagnostic", "profile_missing",
    "profile_note", "remap_drive_path", "run_cli", "run_headless",
    "safe_remove_dir", "safe_remove_file", "sanitize_path_prefixes",
    "save_whitelist", "scandir_files", "scandir_files_parallel", "set_delete_mode",
    "set_dpi_awareness", "trash_supported",
]
