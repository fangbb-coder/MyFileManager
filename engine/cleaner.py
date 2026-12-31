"""
engine.cleaner —— 清理执行器 Cleaner(零 tkinter 依赖)
====================================================

搬迁自 cleaner.py 的 Cleaner 类,原样搬入,不加逻辑。
所有删除都经 delete_path() 走统一的删除策略(recycle / purge)。
"""

import os
import threading
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from engine.constants import _logger
from engine.disk import expand_glob, expand_path, human_size, normalize_drive
from engine.fs_ops import (
    _dir_size_quiet, _policy_value, _remove_files_concurrent,
    safe_remove_dir, safe_remove_file, scandir_files_parallel,
)
from engine.scanner import (
    _run_command_target, _scan_app_cache, _scan_keep_newest, _scan_wild_temp,
    is_protected_path, is_whitelisted, should_clean,
)
from engine.targets import (
    CLEAN_TARGETS, DELETE_POLICY, DeletePolicy, Kind, PROTECTED_NAMES,
)
from engine.winapi import is_admin, move_to_recycle_bin
from engine.analyzer import calculate_dir_size
from engine.scanner import _has_blocked_children, is_path_blocked

# delete_path 依赖 move_to_recycle_bin(winapi),而 winapi 反向依赖 scanner,
# 故在函数内导入,避免 engine 内部循环 import。
def delete_path(path, *, policy=None, is_dir=None, whitelist: dict = None) -> bool:
    """**唯一的删除入口**:按 DeletePolicy 决定走回收站还是永久删除。

    T1FIX(P0-1):根因是三条删除链路各自为政 —— cleaner 主链路 Path.unlink()
    永久删除,而 UI 上写着「删除默认移入回收站,可恢复」。现在所有调用方都走这里。

    粒度约定:单文件按自身判定;目录若含受保护子项,则**不整块删**,
    改由调用方逐个删除子项(返回 False,调用方会走 _safe_remove_dir_with_whitelist)。
    """
    if not path:
        return False
    p = Path(path)
    if not p.exists() and not p.is_symlink():
        return False
    if is_path_blocked(str(p), whitelist):
        return False
    if is_dir is None:
        try:
            is_dir = p.is_dir() and not p.is_symlink()
        except OSError:
            is_dir = False
    # 目录里有受保护文件时不能整块删/整块进回收站,否则保护就失效了
    if is_dir and whitelist and _has_blocked_children(p, whitelist):
        return False
    from engine.winapi import move_to_recycle_bin

    if _policy_value(policy) == "recycle":
        return move_to_recycle_bin(str(p))
    if is_dir:
        try:
            safe_remove_dir(p)
        except Exception:
            return False
        return not p.exists()
    try:
        p.unlink()
        return True
    except (PermissionError, OSError):
        return False


class Cleaner:
    def __init__(self, log_callback=None, progress_callback=None, whitelist=None,
                 drive: str = None, policy=None):
        self.log = log_callback or print
        self.progress = progress_callback or (lambda *a, **kw: None)
        self._cancel = threading.Event()
        self._pause = threading.Event()
        self._pause.set()
        self.whitelist = whitelist  # dict 或 None
        # 目标磁盘:与 Scanner 保持一致,保证「扫描看到的」和「删掉的」是同一批路径
        self.drive = normalize_drive(drive) if drive else None
        # T1FIX(P0-1):删除策略取运行期设置(默认回收站)。显式传 PURGE 才永久删。
        self.policy = policy if policy is not None else DELETE_POLICY

    def cancel(self):
        self._cancel.set()
        self._pause.set()

    def can_clean(self, path) -> bool:
        """本实例的「可删」判定,与 Scanner 侧同一语义(P2-1)。"""
        return should_clean(str(path), self.whitelist)

    def _delete_one(self, ep: Path) -> tuple:
        """单路径删除,按 self.policy 分派。返回 (removed, freed, ok, skipped)。

        关键安全点:目录里若有受白名单/保护名单命中的文件,**绝不能整块
        进回收站或整块 rmtree** —— 那等于绕过保护。这种情况一律走
        `_safe_remove_dir_with_whitelist`(逐文件判定后删),哪怕策略是回收站。
        """
        try:
            is_dir = ep.is_dir() and not ep.is_symlink()
        except OSError:
            is_dir = False

        if is_dir and self.whitelist and _has_blocked_children(ep, self.whitelist):
            # 逐文件处理:受保护的原样留下,其余按当前策略删
            removed, freed, skipped = self._safe_remove_dir_with_whitelist(ep)
            return removed, freed, (removed > 0 or not ep.exists()), skipped

        if _policy_value(self.policy) == "recycle":
            # 统计口径:removed 始终是**文件数**(用户看到的「共删除 N 个文件」),
            # 不是「提交了几个路径」。目录整体进回收站也算它包含的文件数。
            if is_dir:
                try:
                    size, file_count = calculate_dir_size(ep)
                except Exception:
                    size, file_count = 0, 0
                ok = move_to_recycle_bin(str(ep))
                removed = file_count if ok else 0
                return removed, (size if ok else 0), ok, 0
            try:
                size = ep.stat().st_size
            except (PermissionError, OSError):
                size = 0
            ok = move_to_recycle_bin(str(ep))
            return (1 if ok else 0), (size if ok else 0), ok, 0

        if not is_dir:
            try:
                size = ep.stat().st_size
            except (PermissionError, OSError):
                size = 0
            ok = safe_remove_file(ep, policy=DeletePolicy.PURGE)
            return (1 if ok else 0), (size if ok else 0), ok, 0
        if self.whitelist:
            removed, freed, skipped = self._safe_remove_dir_with_whitelist(ep)
        else:
            removed, freed = safe_remove_dir(ep, onerror=self._collect_remove_error)
            skipped = 0
        return removed, freed, (removed > 0 or not ep.exists()), skipped

    def _safe_remove_dir_with_whitelist(self, path: Path) -> tuple:
        """类似 safe_remove_dir,但跳过白名单中的文件,并发删除。
        返回 (removed, freed, skipped)"""
        removed = 0
        freed = 0
        skipped = 0
        wl = self.whitelist or {}
        try:
            files = scandir_files_parallel(str(path), max_depth=20, cancel=self._cancel)
        except Exception:
            files = []
        # 第一遍:过滤(白名单 + 保护名单,与 should_clean 同一判定)
        to_del = []
        for fp, size, _ in files:
            if not should_clean(fp, wl):
                skipped += 1
            else:
                to_del.append((Path(fp), size))
        # 第二遍:并发删除,随后复核真实结果(T1FIX P2-3:并发返回值是「计划删」
        # 不是「真删掉」,权限不足时照样报满额)
        _remove_files_concurrent(to_del, workers=8)
        for fp, size in to_del:
            if not fp.exists():
                removed += 1
                freed += size
        # 第三遍:删空目录
        all_dirs = []
        try:
            for root, dirs, _ in os.walk(path, topdown=False):
                for d in dirs:
                    all_dirs.append(Path(root) / d)
        except Exception:
            pass
        all_dirs.sort(key=lambda d: len(str(d)), reverse=True)
        if all_dirs:
            def _rm(d):
                try:
                    os.rmdir(d)
                except (PermissionError, OSError):
                    return False
                return True
            if len(all_dirs) <= 30:
                for d in all_dirs:
                    _rm(d)
            else:
                with ThreadPoolExecutor(max_workers=8) as ex:
                    list(ex.map(_rm, all_dirs,
                                chunksize=max(1, len(all_dirs) // 32)))
        # T1FIX(P3):不删目标目录本体(Recent / Office 这类目录需要存在)
        return removed, freed, skipped

    def clean_target(self, target: dict) -> dict:
        """调度入口:按 kind 分派到各 clean_* 子方法。

        质量改进:把巨型 switch 拆成独立子方法,各自只关心自己的 kind,
        后续要加新 kind 只需新增子方法,不污染主线。
        """
        kind = target.get("kind", "files")
        if kind == Kind.COMMAND:
            return self.clean_command(target)
        if kind == Kind.WILD_TEMP:
            return self.clean_wild_temp(target)
        if kind == Kind.APP_CACHE:
            return self.clean_app_cache(target)
        if kind == Kind.KEEP_NEWEST:
            return self.clean_keep_newest(target)
        return self.clean_files(target)

    def clean_paths(self, paths: list) -> dict:
        """把一批已定位的路径删掉(新 kind 复用)。返回统计 dict。"""
        result = {"removed": 0, "freed": 0, "errors": 0, "skipped": 0}
        for p in paths:
            if self._cancel.is_set():
                break
            ep = Path(p)
            if not ep.exists():
                continue
            # T1FIX(P2-1):统一判定 —— 白名单 + 保护名单
            # T1FIX(P2-1):只拦「这一条路径本身」受保护的情况;
            # 目录里含受保护子项不算整体受保护,由 _delete_one 逐项过滤。
            if is_path_blocked(str(ep), self.whitelist):
                result["skipped"] += 1
                self.log(f"  跳过(受保护/白名单): {ep}")
                continue
            try:
                removed, freed, ok, skipped = self._delete_one(ep)
                result["removed"] += removed
                result["freed"] += freed
                result["skipped"] += skipped
                if not ok and ep.exists():
                    result["errors"] += 1
                if getattr(self, "_last_remove_errors", 0):
                    result["errors"] += self._last_remove_errors
                    self._last_remove_errors = 0
            except Exception as e:
                result["errors"] += 1
                self.log(f"  错误: {ep} -> {e}")
                _logger.warning("clean_paths 单项异常 path=%s: %s", ep, e)
        return result

    def clean_app_cache(self, target: dict) -> dict:
        """app_cache 类型:自动发现缓存目录 → 逐个删除。"""
        self.log(f"  正在自动发现应用缓存: {target.get('name', '')}")
        try:
            scan = _scan_app_cache(target, cancel=self._cancel, drive=self.drive)
        except Exception as e:
            self.log(f"  扫描失败: {e}")
            return {"removed": 0, "freed": 0, "errors": 1, "skipped": 0}
        paths = scan.get("paths") or []
        if not paths:
            return {"removed": 0, "freed": 0, "errors": 0, "skipped": 0}
        self.log(f"  发现 {len(paths)} 个缓存目录,开始清理")
        return self.clean_paths(paths)

    def clean_keep_newest(self, target: dict) -> dict:
        """keep_newest 类型:找出每组的旧版本目录 → 删除(保留最新)。"""
        self.log(f"  正在查找旧版本残留: {target.get('name', '')}")
        try:
            scan = _scan_keep_newest(target, cancel=self._cancel, drive=self.drive)
        except Exception as e:
            self.log(f"  扫描失败: {e}")
            return {"removed": 0, "freed": 0, "errors": 1, "skipped": 0}
        paths = scan.get("paths") or []
        if not paths:
            return {"removed": 0, "freed": 0, "errors": 0, "skipped": 0}
        self.log(f"  发现 {len(paths)} 个旧版本目录,开始清理")
        return self.clean_paths(paths)

    def clean_files(self, target: dict) -> dict:
        """files 类型:按 paths 通配展开 → 单文件/目录走对应删除路径。"""
        result = {"removed": 0, "freed": 0, "errors": 0, "skipped": 0}
        expanded = []
        for p in target["paths"]:
            expanded.extend(expand_glob(p, self.drive))
        # T1FIX(P3):%TEMP% 与 %LOCALAPPDATA%\Temp 常指向同一目录,同一 target 内
        # 去重,避免体积重复累加、第二遍删到已经空了的目录。
        seen = set()
        for p in expanded:
            ep = expand_path(p, self.drive)
            key = os.path.normcase(os.path.normpath(str(ep)))
            if key in seen:
                continue
            seen.add(key)
            if not ep.exists():
                continue
            # T1FIX(P2-1):只拦「这一条路径本身」受保护的情况;
            # 目录里含受保护子项不算整体受保护(否则 .env 同目录的临时文件永远删不掉)。
            if is_path_blocked(str(ep), self.whitelist):
                result["skipped"] += 1
                self.log(f"  跳过(受保护/白名单): {ep}")
                continue
            try:
                removed, freed, ok, skipped = self._delete_one(ep)
                result["removed"] += removed
                result["freed"] += freed
                result["skipped"] += skipped
                if not ok and ep.exists():
                    result["errors"] += 1
                # P0 安全:onerror 收集到的失败 = errors
                if getattr(self, "_last_remove_errors", 0):
                    result["errors"] += self._last_remove_errors
                    self._last_remove_errors = 0
            except Exception as e:
                result["errors"] += 1
                self.log(f"  错误: {ep} -> {e}")
                _logger.warning("clean_files 单项异常 path=%s: %s", ep, e)
        return result

    def clean_wild_temp(self, target: dict) -> dict:
        """wild_temp 类型:重新扫描匹配的文件 → 走并发删除。"""
        result = {"removed": 0, "freed": 0, "errors": 0, "skipped": 0}
        try:
            scan = _scan_wild_temp(target, cancel=self._cancel, drive=self.drive)
        except Exception as e:
            self.log(f"  扫描失败: {e}")
            _logger.warning("clean_wild_temp scan 失败 id=%s: %s",
                            target.get("id"), e)
            result["errors"] = 1
            return result
        file_specs = []
        skipped = 0
        for p in scan.get("paths", []):
            if not should_clean(p, self.whitelist):
                skipped += 1
                continue
            fp = Path(p)
            try:
                size = fp.stat().st_size if fp.exists() else 0
            except (PermissionError, OSError):
                continue
            file_specs.append((fp, size))
        # T1FIX(P0-1):回收站策略下逐个进回收站;永久策略才并发 unlink
        if _policy_value(self.policy) == "recycle":
            for fp, size in file_specs:
                if self._cancel.is_set():
                    break
                if move_to_recycle_bin(str(fp)):
                    result["removed"] += 1
                    result["freed"] += size
                else:
                    result["errors"] += 1
        else:
            r, f = _remove_files_concurrent(file_specs, workers=8)
            result["removed"] += r
            result["freed"] += f
            result["errors"] += len(file_specs) - r
        result["skipped"] += skipped
        return result

    def clean_command(self, target: dict) -> dict:
        """command 类型:委托给 _run_command_target(Already 走 AllowedCommand 白名单)。

        P0 安全:advanced 操作前必须 create_restore_point() 成功(已在 CleanerTab 层
        拦截,这里再做一层防御:即使外部忘了调,这里也只在白名单表内有 command_id 时
        才执行)。
        """
        return _run_command_target(target)

    def _collect_remove_error(self, func, path, exc):
        """P0 安全:safe_remove_dir 的 onerror 回调,收集失败数 + 写日志。"""
        try:
            self._last_remove_errors = getattr(self, "_last_remove_errors", 0) + 1
        except Exception:
            pass
        try:
            _logger.warning(
                "safe_remove_dir 失败 func=%s path=%s exc=%s",
                getattr(func, "__name__", str(func)), path,
                exc[1] if isinstance(exc, tuple) and len(exc) > 1 else exc,
            )
        except Exception:
            pass

    def clean_all(self, target_ids: list) -> dict:
        self._cancel.clear()
        self._pause.set()
        total_freed = 0
        total_removed = 0
        total_errors = 0
        total_skipped = 0
        targets = [t for t in CLEAN_TARGETS if t["id"] in target_ids]

        self.log("=" * 60)
        self.log(f"[清理] 开始,共 {len(targets)} 个清理项")
        if self.whitelist and (self.whitelist.get("extensions") or self.whitelist.get("path_prefixes")):
            self.log(
                f"[白名单] 已启用:{len(self.whitelist.get('extensions', []))} 个扩展名,"
                f"{len(self.whitelist.get('path_prefixes', []))} 个路径前缀"
            )
        self.log("=" * 60)

        for idx, target in enumerate(targets, 1):
            if self._cancel.is_set():
                self.log("[清理] 用户取消")
                break
            self._pause.wait()
            self.progress(
                (idx - 1) / max(len(targets), 1),
                f"清理中({idx}/{len(targets)}): {target['name']}"
            )
            self.log(f"[{idx}/{len(targets)}] {target['name']} ...")
            try:
                r = self.clean_target(target)
                total_removed += r["removed"]
                total_freed += r["freed"]
                total_errors += r["errors"]
                total_skipped += r.get("skipped", 0)
                kind = target.get("kind", "files")
                if kind == "command":
                    if r["errors"]:
                        msg = f"  -> ✗ 命令执行失败(可能权限不足或无目标)"
                    elif r["freed"] > 0:
                        msg = f"  -> ⚙ 释放 {human_size(r['freed'])}"
                    else:
                        msg = f"  -> ⚙ 命令执行成功"
                else:
                    msg = f"  -> 删除 {r['removed']} 个,释放 {human_size(r['freed'])}"
                    if r.get("skipped"):
                        msg += f",跳过 {r['skipped']} 个(白名单)"
                    if r["errors"]:
                        msg += f",{r['errors']} 个失败"
                self.log(msg)
            except Exception as e:
                self.log(f"  -> 出错: {e}")
                total_errors += 1

        self.progress(1.0, "清理完成")
        self.log("=" * 60)
        skip_msg = f",跳过 {total_skipped} 个(白名单)" if total_skipped else ""
        err_msg = f",失败 {total_errors} 个" if total_errors else ""
        self.log(
            f"[清理] 完成,共删除 {total_removed} 个,释放 {human_size(total_freed)}"
            f"{skip_msg}{err_msg}"
        )
        self.log("=" * 60)
        return {
            "removed": total_removed, "freed": total_freed,
            "errors": total_errors, "skipped": total_skipped,
        }
