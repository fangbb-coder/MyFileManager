# cleaner.py 薄壳化指令（T6 · engine 拆分交接）

> 基线：本清单对应 `cleaner.py` **6756 行**（18:29 版）。
> **cleaner.py 会在薄壳化之前继续小改，行号必然漂。请一律以「起特征 / 止特征」为准，行号只做参照。**
> 每条都给出「起特征（该块首行原文）」与「止特征（该块末行原文）」，
> 用编辑器搜索定位后整块删除即可。
> 目标：把已迁走的引擎实现删掉，改成**逐符号显式 import**（不用 `from engine import *`）。

---

## 0. 铁律

1. **不改任何引擎语义**。只做「删实现 + 加 import + 接钩子」。
2. **逐符号 import**，不用 `*`。`*` 会把 engine 的私有名（`_logger`、`_mp`、`_SKIP_DIRS`…）
   灌进 cleaner 的命名空间，和 Tk 部分撞名时很难查。
3. `engine` 与 `cleaner` 必须**共享同一个对象**（`is` 而非 `==`）。
   这是 `tests/test_engine_import.py::TestCleanerCompatShell` 的断言，
   也是 UI 改 `DELETE_POLICY` 后引擎真的跟着变的唯一保证。
4. 薄壳化完成后，在 cleaner.py 顶部加一行 `_ENGINE_BACKED = True`，
   让那条 `is` 断言从 skip 变成真跑。

### 符号名对照（回答「DeletePolicy 在哪」）

`DeletePolicy` 在 **`engine/targets.py`**，与 cleaner.py 枚举区里那个**同名同物**。
薄壳化后请删掉 cleaner.py 里的定义，改从 engine 导入，单一出处：

```python
from engine.targets import (
    AllowedCommand, CleanTarget, CLEAN_TARGETS, DELETE_POLICY,
    DELETE_POLICY_DEFAULT, DELETE_POLICY_HINT, DeletePolicy, Kind, Level,
    MACHINE_TARGET_IDS, PROTECTED_NAMES, _ALL_SPECS, _CLEAN_TARGET_SPECS,
    _SYSTEM_DRIVE, all_targets_valid, build_allowed_command,
    check_target_registry, get_delete_policy, set_delete_policy,
)
```

同批迁走、**必须一起从 cleaner.py 删掉定义**的还有：`Level`、`Kind`、
`CleanTarget`、`AllowedCommand`、`build_allowed_command`、`all_targets_valid`、
`check_target_registry`、`DELETE_POLICY`、`DELETE_POLICY_DEFAULT`、
`DELETE_POLICY_HINT`、`set_delete_policy`、`get_delete_policy`、
`_CLEAN_TARGET_SPECS`、`_ALL_SPECS`、`_expand_spec_paths`、`CLEAN_TARGETS`、
`MACHINE_TARGET_IDS`、`PROTECTED_NAMES`、`_SYSTEM_DRIVE`。

> 前面列出的 9 组删除区间已经覆盖了这些定义，不必单独再删一遍；
> 这里单独点名是为了**薄壳化后 grep 复核**：`grep -n "^class DeletePolicy\|^class Level\|^CLEAN_TARGETS =" cleaner.py` 应当零命中。

---

## 1. 替换导入区（第 21~45 行，特征：`import os` … `_mp = None`）

**删除**第 39~45 行的 `machine_profile` 可选依赖块（含注释），
**替换为**下面整块（保留原标准库 import，只追加 engine 导入）：

```python
import os
import sys
import shutil
import ctypes
import threading
import subprocess
import json
import time
import re
import gc
import hashlib
import queue
import base64
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed

# ====================== 引擎层(零 tkinter 依赖,见 engine/) ======================
# 引擎已物理拆到 engine/ 包:本文件只保留 Tk 界面(配色、组件、4 个 Tab、主窗口)
# 与启动入口。所有清理/扫描/删除逻辑从 engine 导入,**逐符号显式导入**,
# 不用 `from engine import *` —— 避免 engine 的私有名污染本模块命名空间。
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
```

> 注意：第 21~38 行的标准库 import **一个都不要删**。Tk 部分仍在用
> `os / sys / time / re / json / threading / datetime / subprocess / hashlib`
> 等；`gc` 若当前版本已无用处，可单独确认后再删。

---

## 2. 要删除的代码块（已迁到 engine，逐块删干净）

下表「起特征 / 止特征」都是**原文首行与末行**，用编辑器按特征定位后整块删除。
删除后若留下连续 3 个以上空行，合并成 2 个（PEP8）。

### 2.1 日志与常量段
| 范围(约) | 起特征 | 止特征 | 迁往 |
|---|---|---|---|
| 100~150 | `# ====================== 全局常量 ======================` | `    return _logger`（`get_logger` 函数结束） | `engine/constants.py` |

### 2.2 数据模型段
| 范围(约) | 起特征 | 止特征 | 迁往 |
|---|---|---|---|
| 152~426 | `# ====================== CLEAN_TARGETS 数据模型 ======================` | `    return list(table[command_id])`（`build_allowed_command` 结束） | `engine/targets.py` |
| 1360~1392 | `# 把 spec dict 列表转为 CleanTarget dataclass 列表;模块加载时即校验。`（含 `_ALL_SPECS` / `_expand_spec_paths` / `CLEAN_TARGETS` / `assert all_targets_valid(...)` / `MACHINE_TARGET_IDS` / `PROTECTED_NAMES`） | `}`（`PROTECTED_NAMES` 集合结束） | `engine/targets.py` |

### 2.3 白名单段
| 范围(约) | 起特征 | 止特征 | 迁往 |
|---|---|---|---|
| 1396~1594 | `# ====================== 清理白名单 ======================`（含 `_WHITELIST_FILE`） | `    return _mp.locked_app_hint(path)`（`locked_app_hint` 结束） | `engine/scanner.py`（`DEFAULT_WHITELIST` 在 `engine/constants.py`） |

> **保留** `# ====================== 清理白名单 ======================` 这行注释里的
> 「内置默认白名单」那句说明，可留在原处作导航注释，也可整块删——二者等价。

### 2.4 系统 API 与盘符段
| 范围(约) | 起特征 | 止特征 | 迁往 |
|---|---|---|---|
| 1596~1662 | `# ====================== 工具函数 ======================` | `    return False`（`set_dpi_awareness` 结束） | `engine/winapi.py` |
| 1665~1804 | `# ====================== 盘符处理 ======================` | `        return {"total": 0, "used": 0, "free": 0, "percent": 0, "error": str(e)}`（`get_disk_usage` 结束） | `engine/disk.py`（`_SYSTEM_DRIVE` 在 `engine/targets.py`） |

### 2.5 删除策略与删除/遍历段
| 范围(约) | 起特征 | 止特征 | 迁往 |
|---|---|---|---|
| 1807~1943 | `def _policy_value(policy) -> str:` | `    return 0`（`_dir_size_quiet` 结束） | `engine/fs_ops.py`；其中 `is_path_blocked` / `should_clean` / `_has_blocked_children` 在 `engine/scanner.py`，`delete_path` 在 `engine/cleaner.py` |
| 1946~2122 | `def _delete_collected(files: list, dirs_with_depth: list, root: Path,` | `    return total, count`（`calculate_dir_size` 结束） | `engine/fs_ops.py` |
| 2125~2181 | `def create_restore_point(description: str = "文件管理大师-清理前备份") -> bool:` | `    return False`（`empty_recycle_bin` 结束） | `engine/winapi.py` |
| 2184~2217 | `# ====================== 高性能 walk 工具 ======================`（含 `_SKIP_DIRS` / `_FILE_ATTRIBUTE_REPARSE_POINT` / `_is_reparse_dir`） | `    return name in _SKIP_DIRS`（`_should_skip_dir` 结束） | `engine/fs_ops.py` |
| 2220~2446 | `def scandir_files(root: str, max_depth: int = 8,` | `    return files, dirs_out`（`_scan_for_deletion` 结束） | `engine/fs_ops.py` |
| 2449~2549 | `# SHFileOperationW 结构体(` | `return 0, list(valid) + list(invalid)`（`move_to_recycle_bin_batch` 结束） | `engine/winapi.py` |

### 2.6 扫描器段
| 范围(约) | 起特征 | 止特征 | 迁往 |
|---|---|---|---|
| 2552~3006 | `# ====================== 清理器(原逻辑保留) ======================` | `        return self.results`（`Scanner.scan_all` 结束） | `engine/scanner.py` |

### 2.7 清理器与分析器
| 范围(约) | 起特征 | 止特征 | 迁往 |
|---|---|---|---|
| 3009~3368 | `class Cleaner:` | `        }`（`Cleaner.clean_all` 的 `return {` 字典结束） | `engine/cleaner.py` |
| 3371~3753 | `# ====================== 磁盘分析器 ======================`（或 `class Analyzer:`） | `        return groups[:top_n_groups]` | `engine/analyzer.py` |

### 2.8 回收站体积
| 范围(约) | 起特征 | 止特征 | 迁往 |
|---|---|---|---|
| 4080~4096 | `def get_recycle_bin_size(drive: str = None) -> int:` | `    except Exception:` + `        return 0`（该函数结束） | `engine/winapi.py` |

> ⚠️ 这个函数夹在 `_build_confirm_dialog`（Tk）和 `CleanerTab`（Tk）之间，
> 只删它本身，**不要**连带删掉前后两个 Tk 块。

### 2.9 CLI / 无头模式
| 范围(约) | 起特征 | 止特征 | 迁往 |
|---|---|---|---|
| 6229~6475 | `# ====================== CLI / 入口 ======================` | `            pass`（`run_headless` 的 `finally` 结束，**注意含 tkinter 块，见 3.1**） | `engine/cli.py` |
| 6478~6641 | `def _run_headless_inner(argv: list, as_json: bool) -> int:` | `        return False`（`_has_stdin` 结束） | `engine/cli.py` |
| 6312~6375 | `def prepare_session(targets, *, whitelist=None, allow_advanced: bool = False,` | `        "notes": notes,` + `    }`（函数结束） | `engine/session.py` |

> `prepare_session` 和 `_headless_targets` 在文件里是前后相邻的（6315~6388），
> **只删 `prepare_session`**，`_headless_targets` 一起删（它已迁到 `engine/cli.py`）。

---

## 3. 两处必须特别处理的入口

### 3.1 `run_headless()` 的报告提示钩子

原版 `run_headless()` 末尾会 `import tkinter` 弹 messagebox。engine 版改为
调用 `_report_notifier`。**薄壳化时删掉整个 `run_headless`（已由 engine 提供），
然后在文件尾部（`main()` 之前）补上钩子接线：**

```python
# ---- 无头模式的「报告已保存」提示:引擎不碰 tkinter,这里把钩子接回原实现 ----
def _install_report_notifier() -> None:
    """把 engine.cli 的报告提示钩子接到原来的 messagebox 弹窗上。

    行为与拆分前一致:打包版双击 exe 跑无头模式时,跑完弹一个
    「已完成,报告已保存到 …」。非 frozen 场景 `_headless_redirect_stdout()`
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
                f"无头模式已完成。\n报告已保存到:\n{out_file}",
            )
            root.destroy()
        except Exception:
            pass

    _engine_cli._report_notifier = _notify


_install_report_notifier()
```

> 位置要求：必须在 `TK_AVAILABLE` 定义之后、`main()` 之前。
> 放在模块末尾（`if __name__ == "__main__":` 之前）最稳。

### 3.2 `main()` 里对旧版 UI 的引用

`main()` 保留在 cleaner.py（它是启动入口，不属于引擎）。它引用的
`set_dpi_awareness` / `is_admin` / `run_headless` / `TK_AVAILABLE` /
`MainWindow` 都在薄壳化后的命名空间里，**不需要改**。

---

## 4. 删除后必须仍然存在的符号（自检清单）

薄壳化后跑一遍：

```
python -c "import cleaner; print('OK', len(cleaner.CLEAN_TARGETS))"
```

并确认下面这些名字都还在 cleaner 模块上（Tk 部分与 tests/ 依赖它们）：

**引擎符号（来自 engine，`is` 相同对象）**

`APP_NAME` `APP_VERSION` `CLEAN_TARGETS` `MACHINE_TARGET_IDS` `PROTECTED_NAMES`
`Level` `Kind` `DeletePolicy` `CleanTarget` `AllowedCommand` `build_allowed_command`
`all_targets_valid` `check_target_registry` `DELETE_POLICY` `DELETE_POLICY_DEFAULT`
`DELETE_POLICY_HINT` `set_delete_policy` `get_delete_policy`
`Scanner` `Cleaner` `Analyzer` `delete_path` `should_clean` `is_path_blocked`
`_has_blocked_children` `prepare_session`
`human_size` `get_disk_usage` `list_drives` `normalize_drive` `expand_glob` `expand_path`
`is_admin` `set_dpi_awareness` `create_restore_point` `move_to_recycle_bin`
`move_to_recycle_bin_batch` `get_recycle_bin_size` `calculate_dir_size`
`safe_remove_dir` `safe_remove_file` `scandir_files` `scandir_files_parallel`
`is_whitelisted` `is_protected_path` `load_whitelist` `save_whitelist`
`sanitize_path_prefixes` `locked_app_hint` `_migrate_legacy_appdata`
`_safe_input` `run_cli` `run_headless` `_run_headless_inner` `_headless_targets`
`_print_profile` `_headless_redirect_stdout` `_has_stdin`
`_APP_DIR` `_LOG_FILE` `_SYSTEM_DRIVE` `_mp` `TK_AVAILABLE`

**Tk 符号（留在 cleaner.py，一个都不能删）**

`WC` `_LightTheme` `_DarkTheme` `CURRENT_THEME` `ThemeManager` `apply_theme`
`make_styled_styles` `wechat_optionmenu` `flat_entry` `Card` `_button_palette`
`wechat_button` `ask_typed_confirmation` `_build_confirm_dialog`
`CleanerTab` `BigFilesTab` `FolderSizeTab` `DuplicateTab` `MainWindow`
`_fix_tcl_tk_paths_for_pyinstaller` `main`

> `ui/` 通过 `NewMainWindow(core=sys.modules[__name__])` 拿到本模块，
> 用到 `core.WC / core.CleanerTab / core._SYSTEM_DRIVE / core._mp / core.human_size`
> 等 —— 上面的清单已覆盖，不需要动 `ui/`。

---

## 5. 薄壳化后的验收命令

```bash
# 1) 引擎可独立导入(无 tkinter)
python -c "import sys; sys.modules['tkinter']=None; import engine; print(len(engine.CLEAN_TARGETS))"

# 2) 薄壳仍是完整程序
python -c "import cleaner; print('OK', len(cleaner.CLEAN_TARGETS))"

# 3) 引擎与薄壳共享同一份对象(不再是 skip)
python tests/test_engine_import.py

# 4) 既有回归
python tests/test_all.py
python tests/test_machine_profile.py
python tests/test_functional.py
```

**全部应当全绿**。截至 18:29 版实测：
`test_engine_import.py` 16 passed（1 skip，薄壳化后转真跑）、
`test_all.py` 72 passed、`test_machine_profile.py` 35 passed、
`test_functional.py` 98 passed。

> 背景（已解决，无需处理）：`removed` 曾经在回收站分支按「路径数」计 1 而非「文件数」计 3，
> 导致 `test_functional.py` 的 `files 删 3 个文件` 失败。Lead 已在
> `Cleaner._delete_one` 的 recycle 分支改为先 `calculate_dir_size()` 取 file_count
> 再计 `removed`，`_delete_one` 返回 4 元组 `(removed, freed, ok, skipped)`。
> engine 侧与之一致（逐字节相同），**不需要再动**。

我倾向第一条。`tests/` 不在我的写入范围，等你拍板。