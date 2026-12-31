# 缺陷修复报告 · 2026-12-30

> 来源：对 `fangbb-coder/MyFileManager` 的只读审查报告（`审查报告.md`）。
> 本轮把该报告列出的缺陷**全部**修复，并完成引擎与 GUI 的物理分离。

## 一、结果总览

| 套件 | 结果 |
|---|---|
| `test_all.py` | 72 / 0 |
| `test_functional.py` | 98 / 0 |
| `test_machine_profile.py` | 35 / 0 |
| `test_folder_compare.py` | 27 / 0 |
| `test_dir_compare.py` | 46 / 0 |
| `test_sync_safety.py`（新增） | 92 / 0 |
| `test_engine_import.py`（新增） | 16 / 0 |
| `test_ui_components.py`（新增） | 135 / 0 |
| `test_ui_pages.py`（新增） | 50 / 0 |
| `smoke_ui_pages_real_core.py`（新增，真引擎八页冒烟） | 17 / 0 |

**合计 588 项全部通过，0 失败。**

关键能力核验：

```
引擎可独立导入(屏蔽 tkinter):  106 个清理项
cleaner 可用:                  106 个清理项
薄壳与引擎共享同一对象:        True
默认删除策略:                  DeletePolicy.RECYCLE
切换到永久删除 → 切回:         PURGE → RECYCLE（立即生效）
保护规则残留 %:                0 条（全部可展开）
微信聊天记录保护生效:          True
```

## 二、P0（数据安全）

### P0-1 界面承诺「回收站可恢复」，实际永久删除
- 新增 `DeletePolicy(RECYCLE / PURGE)`，默认 `RECYCLE`。
- 新增唯一删除入口 `delete_path(path, *, policy, is_dir, whitelist)`；`Cleaner`、同步删除、比较页、重复页、大文件页全部走它。
- 界面文案由当前策略派生（`ui/components/policy_text.py`），不再出现与行为不符的承诺。
- 运行期 `DELETE_POLICY` 可切换，设置页有「回收站 / 永久删除」下拉框。

### P0-2 `%ROAMING%` 未定义导致 7 条保护前缀静默失效
- `machine_profile.expand()` 增加别名表（`ROAMING → APPDATA`，大小写不敏感）。
- 新增 `validate_profile()`；`all_targets_valid()` 增加「展开后不得残留 `%`」启动断言。
- 修复前 7 条保护前缀 + 6 个清理项失效 → 修复后 0 条。

### P0-3 「同时清空回收站」无超时死锁
- 改为「先建 Event 与结果位 → 再 `after(0)` 投递 → `wait(timeout=180)`」。
- 超时记警告并继续清理，界面不再卡死。

## 三、P1（高风险）

| 缺陷 | 修复 |
|---|---|
| CLI / 无头模式绕过白名单、高级项无门禁 | 新增 `prepare_session()`，GUI 与 CLI 共用；高级项需 `--allow-advanced` 且为管理员；新增 `--dry-run` / `--recycle` / `--purge` |
| 同步引擎缺源目录校验，可能清空目标 | `_validate_sync_roots()`（isdir + 可读 + 同目录）；`_scan_files()` 返回 `(files, errors)`；有错时 `sync_delete` 中止 |
| 同步误删「源端读不到」的文件 | 读取失败计入 `errors`，`errors > 0` 时降级为只报告差异 |
| `copy_file` 先删目标再复制，失败丢原文件 | 同目录临时文件 + `os.replace()` 原子替换 |
| `cleaner.py` 模块级 Tk 类导致引擎无法导入 | 拆出 `engine/`（12 模块，零 tkinter）；`cleaner.py` 薄壳化为 6756 → 2895 行 |

## 四、P2（正确性 / 性能 / 一致性）

- **扫描值与清理值不一致**：`should_clean()` / `is_path_blocked()` 统一判定。目录含受保护子项时不再整体跳过，改为逐文件判定（修复「`.env` 同目录临时文件永远删不掉」）。
- **删除量统计虚高**：删除后复核，按真实体积差额报告；`removed` 统一为文件数。
- **目录联接重复遍历**：`_is_reparse_dir()`，三处 scandir 循环均跳过 junction。
- **worker 线程直接操作 Tk 控件**：`_run_on_main()` 转投主线程。
- **日志面板折叠时丢弃全部日志**：改为内存缓冲 + 展开回放 + warn/err 徽标。
- **目录比较性能与编码**：二进制整块比较（并修掉「一长一短被judged一致」的漏判）；文本编码改 utf-8 严格 → gbk 严格 → latin-1 兜底；增加取消与分批进度；>2MB 跳过行级 diff。
- **重复文件页可整组删光**：整组全选时强提示且默认取消。
- **相同文件页「删除两侧」危险**：拆为单侧删除（回收站）+ 两侧删除（两道确认 + 输入 DELETE + PURGE）。
- **批量回收站部分失败返回 0 成功**：逐条复核真实成功集合。

## 五、P3（细节）

- `fAnyOperationsAborted` 由 `c_bool` 改 `c_int`（Win32 是 4 字节 BOOL）。
- 清理空目录不再 `rmdir` 目标目录本体。
- 同 target 内路径去重（`%TEMP%` 与 `%LOCALAPPDATA%\Temp` 常重合）。
- `_SKIP_DIRS` 补 `.git` / `node_modules` 等，`_should_skip_dir` 真正生效。
- 删除未使用的 `import gc`。
- `protect_prefixes()` / `allowlist_paths()` 加 `lru_cache`（带源列表 key，规则改了会立刻生效）。
- 同步 mtime 容忍 2 秒；双向冲突生成 `.conflict` 副本；`stop()` 先记日志。

## 六、架构：引擎与 GUI 分离

- `engine/`：`targets / scanner / cleaner / fs_ops / winapi / analyzer / session / cli / disk / constants / profile`。
- 判定标准：`python -c "import sys; sys.modules['tkinter']=None; import engine"` 成功；`engine/**/*.py` 无 tkinter 导入、无模块级 `ctypes.windll`。
- `cleaner.py` 逐符号从 engine 导入（不用 `*`），保留全部 Tk 界面与启动入口。
- 运行期可变的 `DELETE_POLICY` 通过模块级 `__getattr__` 动态转发 —— 修复薄壳化引入的快照问题（否则 UI 切到「永久删除」后引擎仍走回收站）。

## 七、遗留与说明

1. **11 组重复路径**（P2-2）：如 `%LOCALAPPDATA%\pip\cache` 同时属于 `pip_cache`(caution) 与 `machine_python_cache`(local)。会把可清理量重复累加、造成档位语义矛盾。
   本轮**未合并**这些清理项（合并会改变用户可见的清理项语义，且部分位于用户可编辑的 `machine_profile.py`），
   改为在启动期自检并把它们记入日志（`_warn_registry_health()`），使问题可见而非静默。
   如需彻底消除，建议在下一轮把同路径的清理项合并，并在 `all_targets_valid` 里升级为硬校验。

2. **`compare_directories` 默认模式**仍是「大小 + 修改时间」，会漏判「同一毫秒内写出的同大小文件」。
   这是既有约定（并有测试守护），界面上的「按内容(MD5,准)」开关就是该场景的正确入口。
   已在函数 docstring 里写明该边界。

3. **`fm_utils.delete_file` / `delete_directory`** 仍是「永久删除且无基准目录校验」的裸接口（`cleaner.py` 不调用它们）。
   已加警示注释。未来若有调用方，应改走 `engine.cleaner.delete_path`。

4. **打包**：已实测 `python -m PyInstaller --noconfirm --clean cleaner.spec` 成功，
   `dist/文件管理大师V1.0.exe` 12.6 MB。`Analysis-00.toc` 核对结果：engine 11 个模块、
   ui 26 个模块、`machine_profile`、`dir_compare` 全部已收集 —— 修掉了「打包后
   engine/ui 漏模块导致启动即 ImportError」的问题（`cleaner.spec` 增加
   `collect_submodules('engine')`，`build.bat` 同步补 `engine/` 与 `dir_compare.py`）。
   `_install_report_notifier()` 已接线，无头模式的「报告已保存」弹窗在打包路径下仍会触发。