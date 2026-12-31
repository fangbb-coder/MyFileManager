# T1 修复规范 —— cleaner.py（Lead）

> 用途：cleaner.py 曾被并行写入覆盖回 HEAD，T1 的改动需按本文件重做。
> 本文件是**权威设计**，改代码后必须逐条对照勾选。

## 1. 删除策略（P0-1）

```python
class DeletePolicy(str, Enum):
    RECYCLE = "recycle"   # 默认
    PURGE = "purge"

DELETE_POLICY_DEFAULT = DeletePolicy.RECYCLE

DELETE_POLICY = DELETE_POLICY_DEFAULT      # 运行期可变

def set_delete_policy(policy) -> str: ...   # 非法值抛 ValueError
def get_delete_policy() -> DeletePolicy: ...
```

UI 观测点（已被 ui/pages 与 ui/components 使用，不可改名）：
- `cleaner.DELETE_POLICY_DEFAULT`
- `cleaner.DELETE_POLICY`（可读写）
- `cleaner.DeletePolicy`
- `cleaner.set_delete_policy(name)`
- `cleaner.delete_path(path, policy=..., is_dir=..., whitelist=...)`
- `cleaner.ask_typed_confirmation`

## 2. 统一判定与统一删除

- `should_clean(path, whitelist=None, profile=None) -> bool`
  顺序：PROTECTED_NAMES → is_whitelisted（异常时 False）→ is_protected_path。
  **Scanner 与 Cleaner 都调用它**（P2-1），消除「扫描 1.2 GB、实删 0 个」。
- `delete_path(...)`：按 policy 走 `move_to_recycle_bin` 或永久删除；先过 should_clean。
- `safe_remove_file(path, policy=None, whitelist=None)`：委托 delete_path。
- `safe_remove_dir(path, parallel, workers, onerror)`：签名不变，内部不删根目录本体。

## 3. Cleaner 类

```python
Cleaner(log_callback=None, progress_callback=None, whitelist=None,
        drive=None, policy=None)     # policy 缺省取 DELETE_POLICY
```
- `can_clean(path)` = should_clean(path, self.whitelist)
- `_delete_one(ep) -> (removed, freed, ok)`：按 self.policy 分派
- `clean_paths / clean_files / clean_wild_temp` 全部走 `_delete_one` / should_clean
- `_safe_remove_dir_with_whitelist(path) -> (removed, freed, skipped)`：
  删除后**复核文件是否真的消失**再计数（P2-3），不信任并发删除的返回值

## 4. 统计不虚高（P2-3）

`_delete_collected(... policy=None, remove_root=False)`：
- 快路径（>5000 文件）：删前 `_dir_size_quiet(root)`，删后再测，`freed = before-after`；
  `removed` 按 freed/before 比例折算。
- `safe_remove_dir` 的 rmtree 快路径同样处理。
- `_dir_size_quiet(path)`：异常返回 0。

## 5. 回收站死锁（P0-3）

`CleanerTab._clean_worker` 中：
1. 先 `self._rb_event = threading.Event()` + `self._rb_success = False`
2. 再 `self.parent.after(0, lambda: self._confirm_and_empty_recycle(rb_size))`
3. `if self._rb_event.wait(timeout=180): ...  else: 日志「等待确认超时,本次跳过」`

## 6. 回收站 API（P2-11 / P3-1）

- `_SHFILEOPSTRUCTW.fAnyOperationsAborted` 用 `ctypes.c_int`（Win32 BOOL=4 字节）。
- `move_to_recycle_bin_batch` 部分失败时逐条 `os.path.exists` 复核，
  返回真实 `(removed_count, 仍存在的路径)`。

## 7. CLI / 无头（P1-1）

- `prepare_session(targets, *, whitelist=None, allow_advanced=False, admin=None, drive=None, policy=None) -> dict`
  返回 `{targets, whitelist, policy, admin, drive, notes}`：
  白名单 sanitize、非系统盘跳过系统级命令项、非管理员跳过 advanced、
  管理员但未 allow_advanced 也跳过 advanced（不可逆操作需显式开关）。
- `_run_headless_inner`：走 prepare_session；新增 `--dry-run`、`--allow-advanced`、
  `--recycle|--purge`；清理时 `Cleaner(..., whitelist=session["whitelist"], policy=use_policy)`。
- `run_cli()` 选项 1：同样走 prepare_session（默认不执行 advanced）。

## 8. 重复文件全选保护（P2-9）

`DuplicateTab._on_delete`：勾选前按组校验「整组是否全被勾选」，
有则 `messagebox.askyesno(..., icon="warning", default="no")` 强提示并可中止。

## 9. 目标表校验（P0-2 / P2-2 / 建议6）

- `all_targets_valid(targets)`：在 id 唯一之外，新增「展开后路径不得残留 `%`」→ raise。
- `check_target_registry(targets=None) -> {"percent_residue": [...], "duplicate_paths": [...]}`
  （不抛异常，供启动告警与测试使用）
- `_expand_spec_paths(specs)`：建表前把 paths/roots/scan_roots 过一遍 `_mp.expand()`，
  让档案侧的 ROAMING→APPDATA 映射生效。

## 10. 健壮性细节（P3 / P2-4 / P2-6）

- `_SKIP_DIRS` 增加 `.git .svn .hg node_modules __pycache__ .venv`；`_should_skip_dir` 真正被调用。
- `_is_reparse_dir(entry)`：junction/重解析点跳过（三处 scandir 循环都接）。
- `MainWindow._log / _set_status / _clear_log` 经 `_run_on_main(fn)` 转主线程（P2-6）。
- 删除未使用的 `import gc`。
- `clean_files` 内部按 normcase 路径去重（P3-3：%TEMP% 与 %LOCALAPPDATA%\Temp 重合）。

## 11. 验收

```powershell
cd MyFileManager
$env:PYTHONIOENCODING="utf-8"
python -c "import cleaner; print(len(cleaner.CLEAN_TARGETS))"
python tests/test_all.py
python tests/test_functional.py
python tests/test_machine_profile.py
```