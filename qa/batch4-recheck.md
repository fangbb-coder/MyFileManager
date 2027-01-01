# 批次 4（engine 拆分）独立复核报告

- 复核对象：`/home/trae/team/MyFileManager/work`，分支 `trae/agent-15fe2774fe9991fb`，HEAD = `60ee489`
- 批次范围：`0fb81de` → `1f8589b` → `e71c311` → `735de54` → `28598e6` → `6294354` → `9787e23`，加 `0e5aae1`（重着色修复）、`60ee489`（回归测试）
- 基线：`2b90cd1`
- 方式：只读。源码未改一行（`git status --short` 为空，分支未变）。所有数字均为本人复跑所得，未引用开发/架构师给出的任何数字。
- 环境：Linux 沙箱，CPython 3.13.5，**无 tkinter**，非 Windows。基线/HEAD 均用 `git archive` 导出到 `/tmp/qa/{base,head}`，另用 `git clone` 得到 `/tmp/qa/head_git`（保留 `.git`，用于 `dist` 边界断言）。变异/回滚实验在 `/tmp/qa/mut*` 副本上做。

---

## 0. 结论速览

| # | 复核项 | 判定 |
|---|---|---|
| 1 | 结构目标（薄壳 / 零 tkinter / 单向无环 / ui 不 import cleaner） | **通过** |
| 2 | 行为不变（CLI 逐字一致 + 关键符号逐字一致） | **通过** |
| 3 | 测试套件（自跑数字 + 改动性质） | **通过**（含 3 处漏测待补） |
| 4 | 静态门禁（唯一删除入口 / dist 边界） | **部分通过**（有 2 处覆盖缺口） |
| 5 | 回归风险（mock 目标 / 样式串 / sys.path / 再导出） | **部分通过**（1 处新增硬失败模式） |
| 6 | 主题重着色修复（条件导入 / 回归用例有效性） | **通过**（1 处分支未覆盖） |

无 **阻断级** 问题；1 项 **必须修**（测试入口的包遮蔽，见 §4.2），其余为建议级。

---

## 1. 结构目标：通过

### 1.1 `cleaner.py` 是否只剩薄壳

```
$ wc -l /tmp/qa/base/cleaner.py /tmp/qa/head/cleaner.py
  7488 /tmp/qa/base/cleaner.py
   259 /tmp/qa/head/cleaner.py
```

- 行数 259 < 400 达标（原 7488 行，收敛到 3.5%）。
- **零 Tk 类**：`grep -n "^class " cleaner.py` 无匹配；模块级 class 计数为 0（脚本 `dir()` 过滤 `__module__=='cleaner'` 得 `[]`）。
- 模块级只有 5 个函数：`_tk_present` / `__getattr__` / `__dir__` / `_notify_headless_report` / `main`。
- `tkinter` 只出现在 3 处**函数体内**（`_tk_present`、`_notify_headless_report`、`main` 的兜底弹窗），import 期不触碰。UI 名字走 `_UI_EXPORTS` + 模块级 `__getattr__` 惰性导入（22 个名字）。

实测（把 `tkinter` 从 `sys.meta_path` 里屏蔽）：

```
import engine  OK (no tkinter)
import cleaner OK (no tkinter)
cleaner.TK_AVAILABLE -> False
22 个 _UI_EXPORTS 全部可解析,失败 0
```

### 1.2 `engine/*` 是否零 tkinter / 零 ui

```
$ grep -rn -E "tkinter|import ui|from ui" engine/
engine/__init__.py:5,6   (docstring 说明)
engine/*.py:1            (各模块 docstring "零 tkinter 依赖")
engine/winapi.py:67      (docstring "让 tkinter 不被自动缩放模糊")
```

除注释/文档字符串外**无任何 tkinter 或 ui 的 import**。用 meta_path 硬屏蔽 `ui` 包后实测：

```
import engine with ui blocked: OK
engine modules: ['engine','engine.analyzer','engine.cleaner','engine.cli','engine.fs_ops',
                 'engine.scanner','engine.session','engine.targets','engine.winapi']
ui loaded? []
```

### 1.3 `ui/*` 是否不再 import cleaner

```
$ grep -rn -E "^\s*(import cleaner|from cleaner import)" ui/
(无匹配)
```

`ui/` 与 `engine/` 的关系是单向 `ui → engine`（`ui/pages/*` 直接 `from engine.analyzer/fs_ops/scanner/session/targets/winapi import ...`，`ui/components/legacy.py`、`ui/legacy_app.py` 同理），与 `ui/__init__.py` 的声明一致。

### 1.4 依赖是否单向无环

AST 抽取的真实依赖图（engine 包内）：

```
engine.targets  -> (无)
engine.winapi   -> targets
engine.fs_ops   -> targets, winapi
engine.scanner  -> targets, fs_ops
engine.cleaner  -> targets, fs_ops, scanner
engine.analyzer -> fs_ops
engine.session  -> targets, winapi, scanner
engine.cli      -> 以上全部
```

方向与 docstring 宣称完全一致。一处**名义环**：`engine/fs_ops.py`、`engine/session.py` 用 `from engine import targets as rules` 形式，静态分析会认为 `engine.__init__` ↔ 子模块成环；这是包聚合器固有形态（`engine/__init__.py` 先导 `targets`，属性已存在），**运行期无环**。实测：在全新解释器里逐个把 `engine.targets / winapi / fs_ops / scanner / cleaner / analyzer / session / cli` 作为首个被导入模块，8/8 全部成功。

---

## 2. 行为不变：通过

用三种互相独立的证据交叉验证，全部为本人复跑。

### 2.1 源码级：基线 162 个顶层符号逐个对位

脚本把 `2b90cd1:cleaner.py` 的每个顶层 `def/class` 与 HEAD 全部生产文件（`cleaner.py` + `engine/*` + `ui/*`）按名字配对，做去尾空白的逐行 diff：

```
base top-level symbols: 162
identical: 143
CHANGED : 19
MISSING in HEAD: 0
```

19 个变动逐个定性：

| 符号 | 归属（HEAD） | 变动性质 |
|---|---|---|
| `_recycle_tree` `delete_many` `delete_one` `delete_paths` | `engine/fs_ops.py` | 仅把裸调用改成模块限定名（`move_to_recycle_bin` → `winapi.move_to_recycle_bin`、`trash_supported` → `rules.trash_supported`），语义等价 |
| `prepare_clean_session` | `engine/session.py` | 同上（`winapi.is_admin` / `rules.load_whitelist` / `rules.profile_conservative` / `winapi.create_restore_point`） |
| `run_headless` | `engine/cli.py` | 唯一实质改写：报告落盘后的 `import tkinter` 弹窗改为调用 `_report_notifier` 钩子（默认 `None`，由 `cleaner.py` 在 `_tk_present()` 时接回原实现）→ 经 `cleaner.py` 启动时行为一致 |
| `main` | `cleaner.py` | `TK_AVAILABLE` → `_tk_present()`（等价）；`MainWindow()` → `from ui.legacy_app import MainWindow` |
| `BigFilesTab`/`CleanerTab`/`DuplicateTab`/`FolderSizeTab`/`MainWindow`/`_build_confirm_dialog`/`_button_palette`/`flat_entry`/`make_styled_styles`/`wechat_button`/`wechat_optionmenu` | `ui/pages/*`、`ui/legacy_app.py`、`ui/components/legacy.py` | UI 层搬迁（本批次预期内的重写，不在「行为不变」承诺范围） |

再对**关键行为符号**做白名单逐字比对（55 个，全部 identical）：

```
OK  _safe_print / _has_stdin / _stdout_usable                        -> engine/cli.py
OK  normalize_drive / _norm_key / is_protected_path                  -> engine/targets.py
OK  delete_block_reason / _hard_block_reason / _resolve_policy       -> engine/targets.py
OK  trash_supported / get_delete_mode / set_delete_mode              -> engine/targets.py
OK  load_whitelist / save_whitelist / is_whitelisted                 -> engine/targets.py
OK  _migrate_legacy_appdata / profile_conservative / sanitize_path_prefixes -> engine/targets.py
OK  expand_path / _long_path / calculate_dir_size / scandir_files*   -> fs_ops/targets
OK  atomic_copy / safe_remove_file / safe_remove_dir / _delete_collected / delete_path -> fs_ops
OK  is_admin / set_dpi_awareness / list_drives / get_disk_usage      -> engine/winapi.py
OK  create_restore_point / empty_recycle_bin / move_to_recycle_bin*  -> engine/winapi.py
OK  _print_profile / _print_usage / _level_text / _headless_targets  -> engine/cli.py
OK  _would_delete_items / _run_headless_inner / _headless_redirect_stdout -> engine/cli.py
OK  _safe_input / run_cli / _fix_tcl_tk_paths_for_pyinstaller        -> engine/cli.py
OK  _describe_skipped / _resolve_level                               -> engine/session.py
OK  _estimate_command_target / _target_is_system_only / _version_key -> engine/scanner.py
non-identical: []
```

模块级常量 21 个同样逐字一致：`_APP_DIR`（`%APPDATA%\GreenCleaner`）、`_LOG_FILE`、`_SYSTEM_DRIVE`、`_DELETE_MODE`、`DELETE_MODE_TRASH/PERMANENT`、`DELETE_MODES`、`_PROFILE_LOAD_STATE`、`_PROFILE_IMPORT_ERROR`、`PROTECTED_NAMES`、`_PROTECT_SKIP_REASONS`、`DEFAULT_WHITELIST`、`_WHITELIST_FILE`、`_SYSTEM_DIR_NAMES`、`_SYSTEM_SUBTREE_NAMES`、`_SYSTEM_CLEANUP_ALLOW`、`_DEVICE_PREFIXES`、`_FALLBACK_VARS`、`_COMMAND_TIMEOUTS`、`_SKIP_DIRS`、`_TRASH_WARNED`。

`strict_env=(sys.platform == "win32")`、`_mp.validate_rules(...)` 所在档案加载块与基线一致（`machine_profile.py` 本批次 0 改动）。

### 2.2 运行期指纹：基线与 HEAD 除「泄漏的 stdlib 名字」外完全一致

对两棵树分别 dump 同一份指纹并 diff（目标表、常量、纯函数固定输入的输出）：

```
targets_n = 106            valid = True
default_delete_mode = recycle          (默认回收站成立)
DELETE_MODES = ['recycle','purge']
is_protected / block_reason / normalize_drive / _norm_key / human_size / expand_glob
delete_action_text  -> 两边逐字相同
```

唯一差异是 `dir(cleaner)` 里的模块级泄漏名字（基线有 `os/json/logging/threading/time/re/shutil/subprocess/ctypes/tk/ttk/messagebox/Path/datetime/...`，HEAD 没有），以及 HEAD 新增的 `_UI_EXPORTS/_tk_present/_notify_headless_report/engine_cli`。**数据与函数行为零差异。**

（基线 `MACHINE_TARGET_IDS` 的顺序每次运行都不同——这是 `set` 迭代导致的**既有**不确定性问题，`2b90cd1` 同样存在，不是批次 4 引入；比对时已按 id 排序归一。）

### 2.3 CLI 输出 diff（6 次调用，逐字一致）

```
$ (cd base && python cleaner.py <ARGS>) > base.txt ; (cd head && ...) > head.txt ; diff
--profile                      IDENTICAL (50 行)
--profile --json               IDENTICAL (79 行)
--scan                         IDENTICAL (221 行)
--scan --json --ids user_temp  IDENTICAL (26 行)
--scan --json --level local    IDENTICAL (186 行)
--clean --dry-run --json --ids user_temp   IDENTICAL (40 行)
```

6 次调用退出码两边同为 `0`，stdout 逐字节相同（stderr 仅有同样的「24 条保护前缀变量解析不出」环境告警）。

### 2.4 保护 fail-closed（独立验证，不依赖开发用例）

```python
# 目标级判定内部抛异常
with mock.patch.object(engine.targets._mp, "is_protected", side_effect=RuntimeError("boom")):
    delete_block_reason(p)  -> '本机保护前缀'          # is_protected_path 兜底判为受保护
    delete_one(p, PURGE)    -> ok=False, 文件仍在

# 整条判定链抛异常
with mock.patch.object(engine.targets, "is_protected_path", side_effect=RuntimeError("boom")):
    delete_block_reason(p)  -> '保护判定失败(保守)'
    delete_one(p, PURGE)    -> ok=False, 文件仍在
```

两条 fail-closed 路径都在 HEAD 上成立，且与基线的 `delete_block_reason`/`is_protected_path` 实现逐字相同。

### 2.5 删除唯一入口

静态门禁实测（见 §4）显示 `engine/` 下 11 处删除原语全部落在 `engine/fs_ops.py` 的白名单函数内，`engine/winapi.py` 只经 `SHFileOperationW` 回收站接口；业务侧 `delete_one/delete_many/delete_path/delete_paths` 为唯一入口，`ui/pages/*` 全部经 `delete_paths` 或 `Cleaner`。

---

## 3. 测试：通过（含漏测）

### 3.1 自跑数字

在 `git clone` 出来的干净树 `/tmp/qa/head_git`（有 `.git`）上：

```
$ python -m unittest discover -s tests -t .
Ran 102 tests in 1.103s
OK

$ python tests/test_all.py
=== 68 passed, 4 failed ===
```

基线 `2b90cd1` 同机同命令：

```
$ python -m unittest discover -s tests -t .
Ran 100 tests in 1.176s
OK (skipped=1)

$ python tests/test_all.py
=== 68 passed, 4 failed ===
```

逐步核对：
- 102 = 100 + 2（新增 `tests/ui/test_recolor_no_tk.py` 两个用例），**没有任何用例被删掉或改名丢失**。
- 分模块计数 base → head 完全对齐，唯一差异就是新增的 2 例：

```
 44 tests.test_p0_fixes          44 (base)
 25 tests.engine.test_prepare_session
  8 tests.test_startup_safe_print
  5 tests.static.test_single_delete_entry
  5 tests.engine.test_sync_guard / test_sync_failure_report
  3 tests.engine.test_copy_atomic / tests.ui.test_clean_session_flow
  2 tests.static.test_engine_import
 +2 tests.ui.test_recolor_no_tk   (0 → 2)
```

- `discover` 里唯一的 `skipped` 出现在「不是 git 仓库」时跳过的 `dist` 边界断言。**在克隆树里该断言真实执行并通过**（`Ran 102 tests ... OK`，无 skip）。在 `git archive` 导出的无 `.git` 目录里它会 `skipTest`，这点值得注意（见 §4.3）。
- `test_all.py` 的 4 项失败在 base 与 HEAD **逐条同名同因**：

```
FAIL  get_disk_usage C 盘:                        (Linux 无 C 盘)
ERROR set_dpi_awareness 失败不抛/成功 True: AttributeError: module 'ctypes' has no attribute 'windll'
ERROR is_admin 双 API 兜底:                  AttributeError: module 'ctypes' has no attribute 'windll'
ERROR run_cli 无 stdin 优雅退出:              ModuleNotFoundError: No module named 'tkinter'
        （源自该用例自身的 mock.patch("tkinter.messagebox.showerror")，与产品代码无关）
```

  即 `68/4` 与基线**逐项一致**，非拆分引入。（该 tkinter 那条用例单独调用 `test_run_cli_no_stdin_safe` 可通过，说明是套件内顺序耦合，同样在基线上存在。）

### 3.2 测试改动性质：只改指向，未放宽断言

逐条核对 `git diff 2b90cd1 HEAD -- tests/`：

- 断言条数**完全不变**（AST 统计）：

```
tests/test_all.py                     base 244 asserts | head 244
tests/test_p0_fixes.py                base 125 assert* 调用 | head 125
tests/engine/test_prepare_session.py  base  72 | head  72
tests/static/test_single_delete_entry.py base 12 | head 12
tests/ui/test_clean_session_flow.py   base   6 | head   6
tests/test_machine_profile.py         base  74 | head  74
tests/research_smoke.py               base   4 | head   4
```

- `skipTest` / `@unittest.skip` 标记总数 base 2 → head 2，**没有新增跳过**。
- 改动内容仅三类：(a) `mock.patch` 目标从 `cleaner.X` 迁到 `engine.targets/winapi/cli` 或 `ui.pages.junk_files`；(b) 静态断言读取的源码从单文件 `cleaner.py` 改为归属文件；(c) 四处 `sys.path` 顺序修正。**没有一条断言的阈值、期望值或匹配模式被放宽。**
- 值得肯定的两处：`tests/static/test_single_delete_entry.py` 的扫描范围同步补 `engine/`（否则门禁会静默空转，见 §4.2 的反证）；`test_p0_fixes` 把 `_APP_DIR` 打桩改到 `engine.targets`（原来打 `cleaner._APP_DIR` 会写真实 `%APPDATA%`）。

### 3.3 发现的漏测（不影响本次判定，建议补）

1. **默认启动路径无静态守卫**：`test_all.py` 的 `MainWindow` 系列静态断言（`_build_X` 是否都在 `__init__` 调用、`status_lbl` 初始化、响应式布局）全部改为指向 `ui/legacy_app.py`，即**回退界面**；而 `cleaner.main()` 优先启动的是 `ui/app.py`（新骨架），后者没有任何等价断言兜底。
2. **recolor 的「按钮白字豁免」正分支无覆盖**：新用例只覆盖无 tkinter（`_TkShim` → `isinstance` 恒 False）一侧，`preserve_button_text=True`（真实 `tk.Button` + 白色 `fg`）从未被验证（详见 §6.3）。
3. **`test_business_callers_use_entry` 的 expectations 未覆盖 4 个已实装页面**：`ui/pages/{large_files,folder_size,duplicate_files}.py` 确实已 `from engine.fs_ops import delete_paths`，但没进断言表；新增页面接错入口时该用例不会红。

---

## 4. 静态门禁：部分通过

### 4.1 唯一删除入口门禁是「活的」（不是空转）

插桩跑门禁本身：

```
files scanned: 41
delete calls found: 11   whitelisted: 11   offenders: 0

engine/fs_ops.py  safe_remove_file      unlink            L133
engine/fs_ops.py  atomic_copy           remove            L176
engine/fs_ops.py  _delete_collected     rmdir/rmtree      L207/215/231/246
engine/fs_ops.py  _delete_collected>_rm rmdir             L238
engine/fs_ops.py  safe_remove_dir       rmtree            L316
engine/fs_ops.py  _prune_empty_dirs     rmdir             L649
engine/winapi.py  move_to_recycle_bin   SHFileOperationW  L232
engine/winapi.py  move_to_recycle_bin_batch SHFileOperationW L274
```

变异测试（在副本上注入违规，验证门禁会红）：

| 注入位置 | 结果 |
|---|---|
| `engine/scanner.py` 加 `os.remove(path)` | **FAILED** — `engine/scanner.py:486 _sneaky_cleanup.remove` |
| `ui/pages/overview.py` 加 `os.unlink("x")` | **FAILED** — `ui/pages/overview.py:127 _sneaky.unlink` |
| `bench_dup.py`（根级脚本）加 `os.remove("x")` | **OK（漏检）** |

反向验证「扫描范围同步是必要的」：把 `PRODUCTION_DIRS` 改回基线的 `("ui",)` 再跑同一份 HEAD 代码 → **5 tests OK**。也就是说，如果不补 `engine/`，这条门禁在拆分后会扫到 0 个删除调用而**静默通过**。这次补齐是有效修复，不是走过场。

### 4.2 覆盖缺口（建议补）

1. **`bench_dup.py` 不在扫描范围**：`PRODUCTION_FILES` 只有 `cleaner.py / fm_utils.py / file_sync.py / dir_compare.py / machine_profile.py`。`bench_dup.py` 是根级可执行脚本，已实测漏检。此缺口在基线也存在（文件清单未变），非本批次新增，但拆分后根级脚本更多，建议补上或明确列为非生产脚本。
2. **`tests/` 不在扫描范围**：属于设计取舍（测试自身要删临时文件），可接受；但意味着「测试里偷偷写一套删除实现」不会被这条门禁拦住。
3. **`subprocess` 型删除不在 AST 可见范围**：门禁只认 `unlink/remove/rmdir/rmtree/SHFileOperationW`。当前 `engine/` 内 `subprocess` 只有 `scanner.py:340`、`winapi.py:163` 两处，且无 `shell=True`、无 `del/rd/rmdir` 类命令串（已 grep 确认），**当前无实际风险**；建议把「命令型清理必须走 `AllowedCommand` 白名单」写成断言而不是只靠实现约定。

### 4.3 `dist` 边界断言仍有效

```
$ git ls-files dist/            -> 0 行
$ grep -n dist .gitignore       -> dist/*.exe, dist/*.exe.*, dist/*.spec, dist/build/, !dist/.gitkeep
```

在有 `.git` 的树上该用例真实执行并通过（102 例全绿无 skip）。**注意**：它是「查不到 git 就 skip」的软断言，`git archive` 导出、源码 zip 分发、或 CI 里没有 `.git` 时都会静默跳过——本次复核第一次跑 `git archive` 副本时就遇到了 `skipped '当前目录不是 git 仓库'`。建议改为「无 `.git` 时按 `dist/*.exe` 文件存在性断言」而不是直接跳过。

---

## 5. 回归风险：部分通过

### 5.1 `mock.patch` 目标迁移：当前全部正确

全量枚举测试里的打桩目标，逐个确认打桩**在调用点生效**（关键是实现侧必须用「模块属性」访问，而不是 `from X import name` 的早绑定）：

| 打桩目标 | 次数 | 生效原因（已验证） |
|---|---|---|
| `engine_targets.*`（`load_whitelist` / `trash_supported` / `profile_conservative` / `is_protected_path` / `_mp` / `_PROFILE_*`） | 23 | `fs_ops` 用 `rules.trash_supported()`、`session` 用 `rules.load_whitelist()` / `rules.profile_conservative()` / `winapi.create_restore_point()`（调用时属性查找） |
| `engine_winapi.*`（`is_admin` / `create_restore_point` / `move_to_recycle_bin*`） | 21 | `delete_one/delete_many/_recycle_tree` 用 `winapi.move_to_recycle_bin(...)`；`session` 用 `winapi.is_admin()` |
| `junk_page.*`（`messagebox` / `threading` / `Cleaner` / `get_delete_mode` / `_RB_CONFIRM_TIMEOUT`） | 15 | 页面自己持有的名字，打页面模块是对的 |
| `engine_cli.*`（`_safe_input` / `Scanner` / `Cleaner`） | 5 | `run_cli` 内部同名全局 |

剩下 4 处仍在 `cleaner.*` 上的打桩也逐一验证无误：

- `mock.patch("cleaner.delete_path")`（`test_sync_guard`）——`file_sync.py` 在方法体内 `from cleaner import delete_path`（**调用时**导入），所以打 `cleaner` 上的属性有效；
- `mock.patch.object(cleaner._mp, ...)`、`cleaner._logger`——都是同一个对象引用，等效。

**移植里唯一值得记录的隐患**（当前无假绿，但很脆）：`ui/pages/junk_files.py` 用 `from engine.winapi import (create_restore_point, empty_recycle_bin, get_disk_usage, list_drives)` **早绑定**。若将来有测试用 `mock.patch.object(engine_winapi, "create_restore_point")` 去验证**页面**的还原点/清空回收站行为（页面 L652、L870 直接调用），补丁会打空且不报错。建议在文件头注释写明「页面级打桩请打 `ui.pages.junk_files.<name>`」，或在页面内改用 `winapi.xxx()` 形式。

### 5.2 `"WC.*"` 样式字符串完好

机械改名最容易出事的地方，实测结果：

- `"WC.Treeview"`、`"WC.Treeview.Heading"`、`"WC.Horizontal.TProgressbar"`、`"WC.TCombobox"`、`"WC.TNotebook"`、`"WC.TNotebook.Tab"` 共 **32 处字符串，分布在 11 个文件**（`ui/theme/styles.py`、`ui/components/legacy.py`、`ui/components/progress.py`、`ui/legacy_app.py`、4 个实装页面 + `overview/find_same/folder_sync`）。
- 全仓库 `"palette.WC.` 形式的**样式名残留 = 0**（`palette.WC.CARD` 这类属性访问是正确的，`WC` 是就地 `setattr` 的主题类，见 `ui/theme/palette.py` 第 77-129 行）。
- 主题四个类 `_LightTheme / _DarkTheme / WC / ThemeManager` 与函数 `apply_theme` 与基线**逐字相同**。
- `CURRENT_THEME` 会在 `ThemeManager.switch` 里被重新绑定，`cleaner.CURRENT_THEME` 走 `__getattr__` 每次读模块属性、`ui/app.py` 用 `self.core.CURRENT_THEME`，都是运行时读取，不存在「拿到旧值」问题。

### 5.3 `sys.path` / 包遮蔽：**发现一处新增硬失败模式（必须修）**

拆分前 `tests/engine/` 与产品包无冲突；拆分后产品包也叫 `engine`，两者**同名**。实测三种调用方式：

| 调用方式 | 基线 `2b90cd1` | HEAD `60ee489` |
|---|---|---|
| `python -m unittest discover -s tests -t .` | 100 OK | **102 OK** |
| `python -m unittest tests.engine.test_prepare_session`（仓库根） | OK | OK（25 例） |
| `python -m unittest discover -s tests`（**不带 `-t .`**） | 98 tests，**1 error** | 29 tests，**3 failures + 15 errors** |

原因验证：该模式下 `top_level_dir = tests`，`tests/engine/` 被当成顶层包 `engine` 导入，直接遮蔽产品包：

```
$ python -c "import sys; sys.path[:0]=['.','tests']; import engine"   # 仓库根在前 -> OK
$ python -c "import sys; sys.path[:0]=['tests','.']; import cleaner"
ModuleNotFoundError: No module named 'engine.targets'
```

也就是说：**任何人把 `tests/` 放在 `sys.path` 前面，`import cleaner` 就会直接失败**。同理 `tests/ui/` 也遮蔽 `ui/`（这一条在基线就有，本批次新增的 4 处 `sys.path.insert(0, 仓库根)` 把它修对了）。

定性：这条是「响亮失败」而非静默错误，`-t .` 与 `python tests/test_all.py` 两条主路径都绿，所以不阻断；但它是**拆分新增的**（基线同模式下只 1 个 error），任何用 `pytest`/IDE/自建 CI 以 `tests` 为 rootdir 的场景都会踩到。列为必须修。

### 5.4 `cleaner.py` 再导出是否覆盖测试用到的名字

静态抽取 `tests/` 里所有 `from cleaner import ...` 与 `cleaner.<name>` 引用，逐个 `hasattr` 校验：

```
cleaner names referenced by tests: 84
MISSING: []          （仅 '#' 和 'spec' 两个正则噪声）
```

`ui/` 侧经 `core.<name>` 访问的 25 个名字同样全部可解析（`MISSING on cleaner: []`），22 个惰性 UI 导出在无 tkinter 环境下全部可解析。

代价（已在 CHANGES §15.7 记录，实测确认）：兼容壳不再泄漏 `os/json/subprocess/sys/ctypes/Path/tk/ttk/messagebox/...`。老式 `mock.patch("cleaner.subprocess.run")` 现在会得到**明确的 AttributeError**，不是假绿——这是可接受的取舍，实测没有遗留引用（`grep` 全仓库无匹配）。

### 5.5 其他观察（非本批次引入）

- `MACHINE_TARGET_IDS` 顺序不确定（`set` 迭代）：基线与 HEAD 都如此，会影响 GUI 列表顺序与 `--level local` 的呈现顺序。与本次拆分无关，但影响「输出可复现」，建议排序后暴露。
- `pytest tests` 在基线与 HEAD 都是 `104 errors`（手写脚本式用例与 pytest 收集不兼容），两边一致，不算回归；但意味着**只有 unittest 两条命令是有效门禁**。

---

## 6. 主题重着色修复：通过

### 6.1 缺陷本身是真实的，且比 commit message 描述的更严重

`ui/theme/recolor.py` 在 `recolor_tree()` 里对每个无 `_wc_refresh` 的控件、每个 `fg/foreground/activeforeground` 选项求值 `isinstance(widget, tk.Button)`，而模块此前从未导入 `tk` → `NameError` → 被外层 `except Exception: return` 吞掉。因为是 `return` 而不是 `continue`，**该控件连同其整棵子树都不再重着色**。修复前 `0e5aae1^` 的实测输出：

```
recolor_tree(root, color_map)  ->  ROOT_BG ""  ROOT_FG ""  CHILD_BG ""
```

（全部为空串 = 一次都没改写成功。）

### 6.2 条件导入不引入硬依赖

```python
try:
    import tkinter as tk
except ImportError:
    class _TkShim:
        class Button: ...
    tk = _TkShim()
```

- `except ImportError` 覆盖 `ModuleNotFoundError`，与 `ui/components/legacy.py` 既有垫片写法一致。
- 实测：把 `tkinter` 从导入系统屏蔽后 `import ui.theme.recolor` 成功，`tk` 为垫片，`isinstance(x, tk.Button)` 退化为 `False`（仅影响「按钮白字豁免」这一优化，不影响其它重着色）；有 tkinter 时 `tk` 是真实模块，判断语义与拆分前完全一致。
- 残余风险（低）：只捕 `ImportError`。若某环境 `import tkinter` 抛 `TclError` 之类的非 ImportError，模块导入会失败并连带 `ui.app` 导入失败（此时会回退 `ui/legacy_app`，而它同样依赖真 tkinter，属同类问题）。可接受。

### 6.3 回归用例确实能抓住修复前的静默失效

把 `ui/theme/recolor.py` 回滚到 `0e5aae1^` 后跑新增用例：

```
$ python -m unittest tests.ui.test_recolor_no_tk -v      (在回滚副本上)
FAILED (failures=2)

test_button_branch_does_not_raise_name_error:
  AssertionError: 'ROOT_FG #eeeeee' not found in 'ROOT_BG \nROOT_FG \nCHILD_BG \n'
  : fg 未按色表改写,recolor_tree 在按钮判断处提前中断
```

**这条正是我们要的信号**：修复前 3 个颜色全部改写失败（静默失效），断言以可读的方式指出「在按钮判断处提前中断」。在修复后的 HEAD 上该用例通过。

两点小瑕疵（建议，不阻断）：

1. `test_module_imports_without_tkinter` 在修复前失败的原因是子进程脚本末尾 `recolor.tk` 触发 `AttributeError`（脚本崩了），而**不是**「导入失败」——它的失败原因与用例名不符，属幸运捕获。建议该用例只断言子进程 `import ui.theme.recolor` 的返回码，把 `tk` 的判断拆到另一个用例。
2. 用例用 `_StubWidget(winfo_class()=="Button")` 做桩，它永远不是真实 `tk.Button` 实例，因此覆盖的是 `isinstance → False` 分支；`preserve_button_text=True`（真按钮 + 白色 `fg` 不被映射）这条**生产语义至今无测试**。建议补一个继承 `tk.Button` 的假控件（或在有 tkinter 的环境用 `Tk()` + 真按钮）验证「白字不被映射」。

---

## 7. 必须修项与建议

### 必须修（1 项）

**M1｜`tests/engine/` 与产品包 `engine/` 同名，导致 `discover -s tests` 从 1 error 变 15 errors + 3 failures**

- 证据：`2b90cd1` 同模式 `98 tests, FAILED (errors=1, skipped=1)`；`60ee489` `29 tests, FAILED (failures=3, errors=15)`。根因是 `tests/engine/__init__.py` 让 `tests/` 成为 top-level 时把产品包 `engine` 遮蔽。
- 建议：把 `tests/engine/` 改名为 `tests/engine_tests/`（同时改调用方式文档），**或**在仓库根加 `conftest.py` / 统一入口脚本，把 `-t .` 固化；至少要在 `CHANGES.md` 里写明「只支持 `-m unittest discover -s tests -t .` 与 `python tests/test_all.py` 两种调用」。

### 建议（按优先级）

1. **补 `bench_dup.py` 到删除门禁的扫描范围**（或显式声明它非生产脚本），并让 `dist` 断言在无 `.git` 时退化为文件存在性检查而不是直接 skip。
2. **`test_all.py` 的静态断言改回「按归属文件」取源码**：现在 `_read_cleaner_src()` 把 10 个文件拼成一个大字符串，`assertIn("...")` 这类断言的可定位性明显下降（某段代码搬走后断言仍绿）。同时给**默认启动路径 `ui/app.py`** 补上与 `legacy_app` 等价的 `_build_X` / 布局守卫。
3. **写明页面级打桩目标**：`ui/pages/junk_files.py` 对 `engine.winapi` 是早绑定，页面行为验证必须打 `junk_page.create_restore_point` / `junk_page.empty_recycle_bin`；否则将来会出现「补丁打空但测试绿」。
4. **补 recolor 的正分支用例**（真 `tk.Button` + 白字不被映射），并修 `test_module_imports_without_tkinter` 的失败原因错位。
5. **`MACHINE_TARGET_IDS` 排序后暴露**（既有问题，一次修掉可让 CLI/GUI 输出可复现）。
6. **`test_business_callers_use_entry` 的 expectations 补 4 个实装页面**，让「页面必须接统一入口」真正被断言。

---

## 8. Windows 实机待验清单

本环境无 tkinter、无 `ctypes.windll`，以下 23 项**无法在沙箱内证实**，必须在 Windows 上补验（按风险排序）：

### A. 打包与启动（最高优先）
1. `build.bat` 打包后 exe 能启动：`xcopy engine` + `collect_submodules('engine')` 是否真的把 9 个引擎模块收进单文件 exe（本环境只能确认 spec/bat 文本与 `import engine` 成功）。
2. `console=False` 下启动路径的 `_safe_print`：无 stdout 时不崩、`%APPDATA%\GreenCleaner\green_cleaner.log` 有记录。
3. 无头报告落盘后的弹窗：`engine.cli._report_notifier` 经 `cleaner.py` 接回后，双击 exe 跑 `--scan`（非 `--json`）应出现「报告已保存到 …」；直接 `import engine.cli` 调用 `run_headless` 时**不弹**（预期行为变更，需确认无人依赖）。
4. 新版 UI `ui/app.py` 启动成功；故意让它抛异常时能回退 `ui/legacy_app.py` 并写 traceback。

### B. 主题与 UI
5. 浅色 ↔ 深色切换：8 个页面（含未迁移的 `overview/find_same/folder_sync`）**整页重着色生效**——这是 `0e5aae1` 修的那条路径，Linux 完全测不到。
6. 主按钮/危险按钮白字在深色主题下仍为白色（`preserve_button_text` 真分支）。
7. `"WC.Treeview / WC.Horizontal.TProgressbar / WC.TCombobox / WC.TNotebook"` 样式实际生效：`folder_sync`、`overview`、`find_same`、`components/progress` 四个未迁移页面不得回落到 ttk 默认外观（`9787e23` 修的就是这个）。
8. `ttk.Style().theme_use("clam")` 在 Win11 下的实际渲染。

### C. 删除与保护
9. 默认删除走回收站：删一个测试文件 → 资源管理器回收站可见且可还原（`method=recycle`）。
10. 设置为永久删除后：不可恢复，且保护名单（`PROTECTED_NAMES` / `machine_profile` 前缀 / 精确豁免）逐条实测拒绝。
11. `%APPDATA%` 相关：白名单/配置文件落在 `%APPDATA%\GreenCleaner\`，`_migrate_legacy_appdata` 老目录迁移。
12. 回收站不可用场景（网络盘 / 部分 U 盘 / 已禁用回收站）→ 降级为永久删除并给出提示（`_note_trash_unavailable` 只提示一次）。
13. 长路径（>260）与 `\\?\` 前缀、中文/空格路径下的删除。
14. `--drive D` 盘符重映射（`remap_drive_path`）在同一台多盘机器上实跑。

### D. 高级项与命令
15. 高级项门禁：非管理员 + `dism_resetbase` 被剔除；管理员 + `--allow-advanced` 才放行。
16. 还原点：`--clean --ids dism_resetbase --allow-advanced` 前 `create_restore_point()` 成功；关闭系统保护时 fail-closed 中止。
17. `--dry-run` 全程零删除（存在性 + mtime 不变）。
18. `--profile` / `--scan --json` / `--clean --dry-run --json` 在 Windows 上的输出与基线 exe 逐字 diff（本环境只能证明 Linux 侧一致）。

### E. 其它页面
19. 文件夹同步（`ui/pages/folder_sync.py`，1163 行，本次仍在 UI 层）：复制/更新失败如实汇报，不静默成功。
20. 文件夹同步的删除必须经 `cleaner.delete_path`（`from cleaner import delete_path` 的调用时导入在打包后是否仍可用）。
21. 相同文件比对 / 查重页面的删除走 `delete_paths`。
22. 大文件 / 文件夹大小页面在三类扫描中断/取消时的状态。
23. `tests/test_all.py` 的 4 项失败在 Windows 上应转绿（`get_disk_usage`、两处 `ctypes.windll`、`tkinter.messagebox`），届时基线应变成 `72/0`；若仍红即为真回归。

---

## 9. 复核方法学（便于他日重现）

```
git -C work archive 2b90cd1  | tar -x -C /tmp/qa/base          # 基线快照
git -C work archive 60ee489  | tar -x -C /tmp/qa/head          # HEAD 快照
git clone -q --branch trae/agent-15fe2774fe9991fb work /tmp/qa/head_git   # 带 .git,供 dist 断言
# 结构:AST 依赖图 + meta_path 屏蔽 tkinter/ui 的导入实验
# 行为:162 个顶层符号逐字对位 + 55 关键符号 + 21 常量 + 运行期指纹 JSON diff + 6 次 CLI diff
# 测试:两套命令各跑两棵树,分模块计数,AST 统计断言数,skip 标记计数
# 门禁:插桩统计命中数 + 3 组变异注入 + 1 组反向(退回基线扫描范围)
# 修复:把 recolor.py 回滚到 0e5aae1^ 跑新用例
```

全程未修改团队副本任何文件（`git status --short` 为空，分支仍为 `trae/agent-15fe2774fe9991fb`）。
