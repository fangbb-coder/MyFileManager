"""engine.cleaner —— Cleaner 执行器(零 tkinter 依赖)

从 cleaner.py 搬迁,行为不变:接收 Scanner 结果,按会话给定的白名单与
删除策略调用统一删除入口,汇总 removed / freed / recycled / skipped。

边界:本模块不做装配(见 engine.session),不做保护判定(见 engine.targets)。
"""

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from engine.fs_ops import (
    delete_path, delete_paths, expand_glob, expand_path, human_size,
    normalize_drive,
)
from engine.scanner import (
    _run_command_target, _scan_app_cache, _scan_keep_newest, _scan_wild_temp,
)
from engine.targets import (
    CLEAN_TARGETS, Kind, _PROTECT_SKIP_REASONS, _logger, _resolve_policy,
    delete_action_text, locked_app_hint,
)


class Cleaner:
    def __init__(self, log_callback=None, progress_callback=None, whitelist=None,
                 drive: str = None, policy=None, dry_run: bool = False):
        # 标准 §3.2.1:白名单必须显式加载。「没传 = 无白名单」是安全漏洞,
        # 所以这里直接抛异常,强制调用方走 prepare_clean_session() / load_whitelist()。
        if whitelist is None:
            raise ValueError(
                "Cleaner 必须传入 whitelist(标准 §3.2.1):"
                "请先 load_whitelist() 或经 prepare_clean_session() 装配会话"
            )
        self.log = log_callback or print
        self.progress = progress_callback or (lambda *a, **kw: None)
        self._cancel = threading.Event()
        self._pause = threading.Event()
        self._pause.set()
        self.whitelist = whitelist
        self.policy = _resolve_policy(policy)
        self.dry_run = bool(dry_run)
        # 目标磁盘:与 Scanner 保持一致,保证「扫描看到的」和「删掉的」是同一批路径
        self.drive = normalize_drive(drive) if drive else None

    def cancel(self):
        self._cancel.set()
        self._pause.set()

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

    def _delete_one(self, path: Path) -> dict:
        """经统一入口删一个目标,把入口结果翻译成引擎统计 + 用户日志。

        保护校验、回收站/永久删除的取舍全部由 delete_path 负责,
        这里只做计数与提示,不再自己判断「能不能删」。
        """
        res = delete_path(path, mode=self.policy, whitelist=self.whitelist,
                          onerror=self._collect_remove_error,
                          dry_run=self.dry_run)
        out = {"removed": res.get("removed", 0), "freed": res.get("freed", 0),
               "recycled": res.get("recycled", 0),
               "errors": res.get("errors", 0), "skipped": res.get("skipped", 0)}
        if res.get("ok"):
            return out
        if res.get("reason") in _PROTECT_SKIP_REASONS:
            out["skipped"] += 1
            self.log(f"  跳过({res['reason']}): {path}", "warn")
        elif res.get("method") == "skipped":
            out["skipped"] += 1
            self.log(f"  跳过: {path} ({res.get('reason')})", "warn")
        else:
            out["errors"] += 1
            self.log(f"  失败: {path} ({res.get('reason')})", "warn")
            _logger.warning("删除失败 path=%s method=%s reason=%s hint=%s",
                            path, res.get("method"), res.get("reason"),
                            locked_app_hint(str(path)))
        return out

    def clean_paths(self, paths: list) -> dict:
        """把一批已定位的路径删掉(新 kind 复用)。返回统计 dict。"""
        result = {"removed": 0, "freed": 0, "recycled": 0,
                  "errors": 0, "skipped": 0}
        for p in paths:
            if self._cancel.is_set():
                break
            ep = Path(p)
            if not ep.exists():
                continue
            res = self._delete_one(ep)
            result["removed"] += res["removed"]
            result["freed"] += res["freed"]
            result["recycled"] += res.get("recycled", 0)
            result["errors"] += res["errors"]
            result["skipped"] += res["skipped"]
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
        """files 类型:按 paths 通配展开 → 交给统一删除入口。"""
        result = {"removed": 0, "freed": 0, "errors": 0, "skipped": 0}
        expanded = []
        for p in target["paths"]:
            expanded.extend(expand_glob(p, self.drive))
        for p in expanded:
            ep = expand_path(p, self.drive)
            if not ep.exists():
                continue
            # 保护名单、白名单都在 _delete_one → delete_path 内部强制校验
            res = self._delete_one(ep)
            result["removed"] += res["removed"]
            result["freed"] += res["freed"]
            result["errors"] += res["errors"]
            result["skipped"] += res["skipped"]
        return result

    def clean_wild_temp(self, target: dict) -> dict:
        """wild_temp 类型:重新扫描匹配的文件 → 交给统一删除入口。"""
        result = {"removed": 0, "freed": 0, "errors": 0, "skipped": 0}
        try:
            scan = _scan_wild_temp(target, cancel=self._cancel, drive=self.drive)
        except Exception as e:
            self.log(f"  扫描失败: {e}")
            _logger.warning("clean_wild_temp scan 失败 id=%s: %s",
                            target.get("id"), e)
            result["errors"] = 1
            return result
        paths = [p for p in scan.get("paths", [])
                 if not self._cancel.is_set()]
        stats = delete_paths(paths, mode=self.policy, whitelist=self.whitelist,
                             dry_run=self.dry_run)
        result["removed"] += stats["removed"]
        result["freed"] += stats["freed"]
        result["skipped"] += stats["skipped"]
        result["errors"] += stats["errors"]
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
        total_recycled = 0
        total_removed = 0
        total_errors = 0
        total_skipped = 0
        targets = [t for t in CLEAN_TARGETS if t["id"] in target_ids]

        self.log("=" * 60)
        self.log(f"[清理] 开始,共 {len(targets)} 个清理项")
        wl = self.whitelist or {}
        ext_n = len(wl.get("extensions") or [])
        pre_n = len(wl.get("path_prefixes") or [])
        if ext_n or pre_n:
            self.log(f"[白名单] 已启用:{ext_n} 个扩展名,{pre_n} 个路径前缀")
        else:
            # 标准 §3.2.1:白名单为空也必须留痕,避免「到底有没有保护」说不清
            self.log("[白名单] 0 条(默认扩展名已启用)")
        self.log(f"[删除方式] {delete_action_text(self.policy)}")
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
                total_recycled += r.get("recycled", 0)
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
                    if r.get("recycled"):
                        msg = (f"  -> 已移入回收站 {r['removed']} 个"
                               f"(约 {human_size(r['recycled'])})")
                    else:
                        msg = f"  -> 删除 {r['removed']} 个,释放 {human_size(r['freed'])}"
                    if r.get("skipped"):
                        msg += f",跳过 {r['skipped']} 个(受保护/白名单)"
                    if r["errors"]:
                        msg += f",{r['errors']} 个失败"
                self.log(msg)
            except Exception as e:
                self.log(f"  -> 出错: {e}")
                total_errors += 1

        self.progress(1.0, "清理完成")
        self.log("=" * 60)
        skip_msg = f",跳过 {total_skipped} 个(受保护/白名单)" if total_skipped else ""
        err_msg = f",失败 {total_errors} 个" if total_errors else ""
        if total_recycled:
            self.log(
                f"[清理] 完成,共移入回收站 {total_removed} 个"
                f"(约 {human_size(total_recycled)})"
                f"{skip_msg}{err_msg}"
            )
            self.log("[清理] 提示:文件在回收站里,清空回收站后才会真正释放磁盘空间")
        if total_freed:
            self.log(
                f"[清理] 已永久删除并释放 {human_size(total_freed)}"
                f"{skip_msg}{err_msg}"
            )
        if not total_recycled and not total_freed:
            self.log(f"[清理] 完成,未删除任何文件{skip_msg}{err_msg}")
        self.log("=" * 60)
        return {
            "removed": total_removed, "freed": total_freed,
            "recycled": total_recycled,
            "errors": total_errors, "skipped": total_skipped,
        }
