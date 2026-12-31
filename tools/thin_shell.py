"""cleaner.py 薄壳化：删掉已迁到 engine/ 的实现，改成逐符号 import。

为什么用脚本而不是手工逐段 edit：
  9 组删除区间 + 导入区替换，手工做极易漏段或切错边界；脚本按
  「起特征/止特征」定位，命中数量不符就整体中止，不产生半成品。

铁律（见 engine/THIN_SHELL_INSTRUCTIONS.md）：
  · 不改任何引擎语义，只删实现 + 加 import + 接钩子
  · 逐符号 import，不用 *
  · engine 与 cleaner 必须共享同一对象（is）
"""
import re
import sys
from pathlib import Path

P = Path("cleaner.py")
src = P.read_text(encoding="utf-8")
orig = src
log = []

# 这些内容必须留在 cleaner.py（Tk 部分 / 启动入口），任何删除区间若包含它们
# 就说明边界切错了——宁可直接失败，也不要产出语法错误的半成品。
# 注意��_CLEAN_TARGET_SPECS 不在守卫里：它已整体迁到 engine/targets.py，本就该删。
SAFETY_ANCHORS = (
    "class Card(tk.Frame)",
    "class CleanerTab:",
    "class BigFilesTab:",
    "class FolderSizeTab:",
    "class DuplicateTab:",
    "class MainWindow:",
    "def main():",
    "def ask_typed_confirmation(",
    "def make_styled_styles(",
    "class WC:",
)


def cut_def(name_line_feature, label, *, next_top_level=True):
    """删掉以 name_line_feature 开头的整个顶层 def/class（含其注释块）。

    比「起止特征」稳：结束位置由缩进结构决定，不依赖函数内部某一行长什么样。
    next_top_level=True 时向后续删到下一个顶层定义/装饰器/大分隔注释。
    """
    global src
    lines = src.splitlines(keepends=True)
    si = None
    for i, ln in enumerate(lines):
        if ln.startswith(name_line_feature) or ln.startswith("    " + name_line_feature):
            si = i
            break
    if si is None:
        raise SystemExit(f"[FAIL] {label}: 找不到 {name_line_feature!r}")
    # 向上吞掉紧邻的注释行（函数上方的说明）
    start = si
    while start > 0 and (lines[start - 1].lstrip().startswith("#")
                         or lines[start - 1].strip() == ""):
        if lines[start - 1].strip() == "":
            break
        start -= 1
    # 向下找下一个顶层语句（顶格的非空、非续行）
    end = si + 1
    base_indent = 0
    while end < len(lines):
        ln = lines[end]
        stripped = ln.rstrip("\n")
        if stripped and not stripped.startswith((" ", "\t")) and not stripped.startswith(")"):
            # 顶格：新的顶层定义或注释分隔
            if (stripped.startswith(("def ", "class ", "@", "#", "if __name__"))
                    or stripped[0].isalpha() and "=" in stripped):
                break
        end += 1
    del lines[start:end]
    src = "".join(lines)
    log.append(f"{label}: 删除 {end - start} 行（{name_line_feature}）")


def cut(start_feature, end_feature, name, *, include_end=True, stop_before=None):
    """按特征删掉 [start_feature, end_feature] 的整块。

    stop_before 给出时,删到该特征所在行**之前**为止(用于「删到下一个小节标题」
    的场景,避免把下一节的开头一起吞掉)。
    """
    global src
    lines = src.splitlines(keepends=True)
    si = None
    for i, ln in enumerate(lines):
        if start_feature in ln:
            si = i
            break
    if si is None:
        raise SystemExit(f"[FAIL] {name}: 找不到起特征 {start_feature!r}")
    ei = None
    for j in range(si, len(lines)):
        if end_feature in lines[j]:
            ei = j
            break
    if ei is None:
        raise SystemExit(f"[FAIL] {name}: 从起特征之后找不到止特征 {end_feature!r}")
    cut_to = ei if stop_before else (ei + 1 if include_end else ei)
    removed = cut_to - si
    # 边界自检：这一段里不能含有「必须保留」的锚点，含了就说明切过头了
    block = "".join(lines[si:cut_to])
    for guard in SAFETY_ANCHORS:
        if guard in block:
            raise SystemExit(
                f"[FAIL] {name}: 待删区间包含必须保留的锚点 {guard!r}"
                f"（起特征 {start_feature!r} / 止特征 {end_feature!r}），边界切错"
            )
    del lines[si:cut_to]
    src = "".join(lines)
    log.append(f"{name}: 删除 {removed} 行")


# ---------------------------------------------------------------- 1. 导入区
OLD_IMPORT_HEAD = '''import os
import sys
import shutil
import ctypes
import threading
import subprocess
import json
import time
import re
import hashlib
import queue
import base64
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
'''
NEW_IMPORT = OLD_IMPORT_HEAD + '''
# ====================== 引擎层(零 tkinter 依赖,见 engine/) ======================
# 引擎已物理拆到 engine/ 包:本文件只保留 Tk 界面（配色、组件、4 个 Tab、
# 主窗口）与启动入口。清理/扫描/删除逻辑一律从 engine 逐符号导入。
#
# 不用 `from engine import *`:engine 的私有名（_logger / _mp / _SKIP_DIRS…）
# 会灌进本模块命名空间，和 Tk 部分撞名时极难排查。
from engine.constants import (
    APP_NAME, APP_VERSION, DEFAULT_WHITELIST, _APP_DIR, _LOG_FILE, _logger,
    get_logger,
)
from engine.profile import _mp
from engine.targets import (
    AllowedCommand, CleanTarget, CLEAN_TARGETS, DELETE_POLICY,
    DELETE_POLICY_DEFAULT, DELETE_POLICY_HINT, DeletePolicy, Kind, Level,
    MACHINE_TARGET_IDS, PROTECTED_NAMES, _ALL_SPECS, _CLEAN_TARGET_SPECS,
    _SYSTEM_DRIVE, all_targets_valid, build_allowed_command,
    check_target_registry, get_delete_policy, set_delete_policy,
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
from engine.winapi import (
    create_restore_point, empty_recycle_bin, get_recycle_bin_size, is_admin,
    move_to_recycle_bin, move_to_recycle_bin_batch, set_dpi_awareness,
    _SHFILEOPSTRUCTW,
)
from engine.scanner import (
    _COMMAND_TIMEOUTS, _WHITELIST_FILE, _discover_cache_dirs,
    _estimate_command_target, _has_blocked_children, _migrate_legacy_appdata,
    _register_cleanmgr_categories, _run_command_target, _scan_app_cache,
    _scan_keep_newest, _scan_wild_temp, _target_is_system_only, _version_key,
    Scanner, is_path_blocked, is_protected_path, is_whitelisted, load_whitelist,
    locked_app_hint, sanitize_path_prefixes, save_whitelist, should_clean,
)
from engine.cleaner import Cleaner, delete_path
from engine.analyzer import Analyzer
from engine.session import prepare_session
from engine.cli import (
    _has_stdin, _headless_redirect_stdout, _headless_targets, _print_profile,
    _run_headless_inner, _safe_input, run_cli, run_headless,
)

# 标记:引擎已由 engine/ 提供(供 tests/test_engine_import.py 识别薄壳已完成)
_ENGINE_BACKED = True
'''
if OLD_IMPORT_HEAD not in src:
    raise SystemExit("[FAIL] 导入区锚点未命中")
# 替换「标准库 import 块 + 本机档案可选依赖块（到 class _NullProfile 之前）」
m = re.search(r"\nclass _NullProfile:", src)
if not m:
    raise SystemExit("[FAIL] 找不到 _NullProfile,导入区边界不明")
pre = src[:src.index(OLD_IMPORT_HEAD)]
rest = src[m.start():]
src = pre + NEW_IMPORT + rest
log.append("导入区: 换成 engine 逐符号 import + _ENGINE_BACKED")

# ------------------------------------------- 2. 删除已迁走的实现（按特征）
# 2.1 日志与常量段
cut("# ====================== 全局常量 ======================",
    "    return _logger", "2.1 全局常量/get_logger")

# 2.2 数据模型段（Level/Kind/DeletePolicy/CleanTarget/校验/AllowedCommand 全段）
cut("# ====================== CLEAN_TARGETS 数据模型 ======================",
    "# ====================== 微信风格配色",
    "2.2 数据模型/AllowedCommand", stop_before=True)
# 清理项配置大表 + 建表校验 + PROTECTED_NAMES（engine/targets.py 已完整含这些）
cut("# ====================== 清理项配置 ======================",
    "# ====================== 清理白名单 ======================",
    "2.2b 清理项配置表/建表/CLEAN_TARGETS/PROTECTED_NAMES", stop_before=True)

# 2.3 白名单段
cut("# ====================== 清理白名单 ======================",
    "# ====================== 工具函数 ======================",
    "2.3 白名单", stop_before=True)

# 2.4 系统 API 与盘符段
cut("# ====================== 工具函数 ======================",
    "# ====================== 盘符处理 ======================",
    "2.4a 工具函数/set_dpi_awareness", stop_before=True)
# 盘符段之后紧跟的删除策略/删除入口段（中间无小节标题），一起按函数边界切
cut("# ====================== 盘符处理 ======================",
    "def _policy_value(policy) -> str:",
    "2.4b 盘符/get_disk_usage", stop_before=True)

# 2.5 删除策略与删除/遍历段
cut("def _policy_value(policy) -> str:",
    "def _delete_collected(files: list, dirs_with_depth: list, root: Path,",
    "2.5a _policy_value.._dir_size_quiet", stop_before=True)
cut("def _delete_collected(files: list, dirs_with_depth: list, root: Path,",
    "def create_restore_point(",
    "2.5b _delete_collected/calculate_dir_size", stop_before=True)
cut_def("def create_restore_point(", "2.5c create_restore_point/empty_recycle_bin")
cut("# ====================== 高性能 walk 工具 ======================",
    "def scandir_files(root: str, max_depth: int = 8,",
    "2.5d _SKIP_DIRS/_is_reparse_dir", stop_before=True)
cut("def scandir_files(root: str, max_depth: int = 8,",
    "# SHFileOperationW 结构体(",
    "2.5e scandir/_scan_for_deletion", stop_before=True)
cut("# SHFileOperationW 结构体(",
    "# ====================== 清理器(原逻辑保留) ======================",
    "2.5f SHFileOperationW/move_to_recycle_bin_batch", stop_before=True)

# 2.6 扫描器段
cut("# ====================== 清理器(原逻辑保留) ======================",
    "class Cleaner:",
    "2.6 Scanner", stop_before=True)

# 2.7 清理器与分析器
cut("class Cleaner:", "class Analyzer:",
    "2.7a Cleaner", stop_before=True)
cut("class Analyzer:",
    "# ====================== 微信风格 UI 组件",
    "2.7b Analyzer", stop_before=True)

# 2.8 回收站体积（夹在 Tk 块之间，只删它本身）
cut_def("def get_recycle_bin_size(", "2.8 get_recycle_bin_size")

# 2.9 CLI / 无头模式（整段迁到 engine/cli.py；到 _fix_tcl_tk_paths 之前为止）
cut("# ====================== CLI / 入口 ======================",
    "def _fix_tcl_tk_paths_for_pyinstaller():",
    "2.9 CLI/无头模式", stop_before=True)

# ------------------------------------------------------- 3. 钩子接线
HOOK = '''

# ---- 无头模式的「报告已保存」提示:引擎不碰 tkinter,这里把钩子接回原实现 ----
def _install_report_notifier() -> None:
    """把 engine.cli 的报告提示钩子接到原来的 messagebox 弹窗上。

    行为与拆分前一致:打包版双击 exe 跑无头模式时,跑完弹一个
    「已完成,报告已保存到 …」。非 frozen 场景 _headless_redirect_stdout()
    返回 (None, None),钩子根本不会被调用。
    """
    import engine.cli as _engine_cli

    def _notify(out_file: str) -> None:
        if not TK_AVAILABLE:
            return
        try:
            import tkinter as _tk
            from tkinter import messagebox as _mb
            root = _tk.Tk()
            root.withdraw()
            _mb.showinfo(
                APP_NAME,
                f"无头模式已完成。\\n报告已保存到:\\n{out_file}",
            )
            root.destroy()
        except Exception:
            pass

    _engine_cli._report_notifier = _notify


'''
anchor = "\ndef main():\n"
if anchor not in src:
    raise SystemExit("[FAIL] 找不到 def main(),无法插入钩子")
src = src.replace(anchor, HOOK + "_install_report_notifier()\n" + anchor, 1)
log.append("钩子: _install_report_notifier 接线")

# ------------------------------------------------------- 4. 语法自检
try:
    compile(src, str(P), "exec")
except SyntaxError as e:
    raise SystemExit(f"[FAIL] 薄壳化后语法错误: {e}")

# ------------------------------------------------------- 5. 写盘
backup = P.with_suffix(".py.bak_thin")
backup.write_text(orig, encoding="utf-8")
P.write_text(src, encoding="utf-8")
print(f"薄壳化完成，{len(log)} 步；备份 {backup.name}")
for line in log:
    print("  ·", line)
print(f"行数: {len(orig.splitlines())} -> {len(src.splitlines())}")