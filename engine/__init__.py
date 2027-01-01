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

__all__ = [
    "APP_NAME", "APP_VERSION", "AllowedCommand", "CLEAN_TARGETS", "CleanTarget",
    "DEFAULT_WHITELIST", "DELETE_MODES", "DELETE_MODE_PERMANENT",
    "DELETE_MODE_TRASH", "DeleteContext", "DeletePolicy", "DeleteResult", "Kind",
    "Level", "MACHINE_TARGET_IDS", "PROTECTED_NAMES", "_ALL_SPECS", "_APP_DIR",
    "_CLEAN_TARGET_SPECS", "_DELETE_MODE", "_DEVICE_PREFIXES", "_FALLBACK_VARS",
    "_LOG_FILE", "_NullProfile", "_PROFILE_IMPORT_ERROR", "_PROFILE_LOAD_STATE",
    "_PROTECT_SKIP_REASONS", "_SYSTEM_CLEANUP_ALLOW", "_SYSTEM_DIR_NAMES",
    "_SYSTEM_DRIVE", "_SYSTEM_SUBTREE_NAMES", "_TRASH_WARNED", "_WHITELIST_CACHE",
    "_WHITELIST_FILE", "_cached_whitelist", "_entry_whitelist",
    "_expand_with_fallback", "_hard_block_reason", "_is_system_cleanup_target",
    "_logger", "_long_path", "_migrate_legacy_appdata", "_mp", "_norm_key",
    "_note_trash_unavailable", "_resolve_policy", "_strip_component_pads",
    "_strip_device_prefix", "_system_cleanup_allow_keys", "_system_dir_keys",
    "all_targets_valid", "build_allowed_command", "delete_action_text",
    "delete_block_reason", "get_delete_mode", "get_logger", "is_protected_path",
    "is_whitelisted", "load_whitelist", "locked_app_hint", "normalize_drive",
    "profile_conservative", "profile_diagnostic", "profile_missing",
    "profile_note", "sanitize_path_prefixes", "save_whitelist", "set_delete_mode",
    "trash_supported",
]
