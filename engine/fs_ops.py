"""engine.fs_ops —— 文件系统操作与唯一删除入口(零 tkinter 依赖)

从 cleaner.py 搬迁,行为不变:

  1. 路径工具:盘符重映射、变量展开、通配展开、容量格式化
  2. 文件原语:原子替换复制、安全删除、目录统计、并发遍历(scandir_*)
  3. 统一删除入口 delete_one / delete_many(兼容包装 delete_path / delete_paths)
     —— 默认回收站、保护名单强制校验、盘符根与系统目录硬拒绝、
        保护判定异常 fail-closed;永久删除仅用户本会话显式选择时才走。

边界:本模块不定义清理项、不读白名单配置(判据全部来自 engine.targets),
也不产生界面文案(delete_action_text 只返回字符串,由 UI 层展示)。
"""

import os
import queue
import re
import shutil
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from engine import targets as rules
from engine import winapi
from engine.targets import (
    DELETE_MODE_PERMANENT, DELETE_MODE_TRASH, DeleteContext, DeleteResult,
    PROTECTED_NAMES, _PROTECT_SKIP_REASONS, _SYSTEM_DRIVE, _logger, _mp,
    _note_trash_unavailable, _resolve_policy, delete_block_reason,
    locked_app_hint, normalize_drive,
)


def remap_drive_path(path: str, drive: str) -> str:
    """把写死的系统盘绝对路径重映射到目标盘。

    规则:
      - `%TARGET_DRIVE%` 占位符 → 目标盘(供「所选盘」类通用清理项使用)
      - 含 % 环境变量的路径(用户级目录)不重映射 —— 它们不在目标盘上
      - 以盘符开头的绝对路径(C:\\Windows\\Temp)→ 目标盘(D:\\Windows\\Temp)
    """
    if not path:
        return path
    drv = normalize_drive(drive)
    if "%TARGET_DRIVE%" in path.upper():
        return re.sub(r"%TARGET_DRIVE%", drv + ":", path, flags=re.IGNORECASE)
    if "%" in path:
        return path
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", path)
    if not m:
        return path
    return f"{drv}:\\{m.group(2)}"


def expand_path(p: str, drive: str = None) -> Path:
    """展开环境变量与用户目录。drive 非空时先把系统盘路径重映射到该盘。

    变量展开统一走 machine_profile.expand —— 只认 Windows 标准变量
    (%APPDATA% / %LOCALAPPDATA% / %USERPROFILE% 等),未知变量在档案加载阶段就报错。
    """
    raw = remap_drive_path(p, drive) if drive else p
    return Path(_mp.expand(raw))


def expand_glob(path: str, drive: str = None) -> list:
    """把带通配符的路径展开成实际存在的路径列表。

    处理顺序很关键:
      1. 盘符重映射(drive 非空时)—— 只对写死的系统盘绝对路径生效
      2. 展开环境变量与用户目录 —— 必须先展开,否则 %USERPROFILE%\\... 的
         父目录判断会落在字面量路径上,永远 exists() == False
      3. 逐段展开通配符 —— 支持多级通配
         (如 %LOCALAPPDATA%\\Packages\\Microsoft.WindowsStore_*\\LocalCache)
    """
    if "*" not in path and "?" not in path:
        return [path]
    raw = remap_drive_path(path, drive) if drive else path
    raw = _mp.expand(raw)

    parts = Path(raw).parts
    if not parts:
        return []
    anchor = Path(parts[0])
    rest = list(parts[1:])

    # 收集当前所有候选前缀
    candidates = [anchor]
    for part in rest:
        nxt = []
        for base in candidates:
            if any(ch in part for ch in "*?"):
                if not base.exists():
                    continue
                try:
                    nxt.extend(base.glob(part))
                except (OSError, ValueError):
                    continue
            else:
                nxt.append(base / part)
        candidates = nxt
        if not candidates:
            return []

    # 只保留真实存在的路径
    return [str(c) for c in candidates if c.exists()]


def human_size(num) -> str:
    if num is None:
        return "-"
    try:
        num = float(num)
    except (TypeError, ValueError):
        return str(num)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if abs(num) < 1024.0:
            return f"{num:.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} PB"


def safe_remove_file(path: Path) -> bool:
    """永久删除单文件(底层原语)。

    对外请用统一入口 delete_path —— 它默认走回收站,并强制校验保护名单。
    NTFS 上 chmod 几乎无效,直接放弃 chmod 回退以省一次 syscall。
    """
    if not path.exists():
        return False
    if path.name in PROTECTED_NAMES:
        return False
    try:
        path.unlink()
        return True
    except (PermissionError, OSError):
        return False


def atomic_copy(source: str, dest: str, overwrite: bool = True) -> bool:
    """原子复制文件:写同目录临时文件 → `os.replace` 覆盖目标。

    覆盖场景不再「先删目标再拷贝」(旧实现一旦拷贝失败,旧文件也没了);
    临时文件的创建与清理都只发生在引擎层,保证删除入口唯一
    (标准 §1.1:入口外不得出现 os.remove / unlink / rmtree)。
    """
    src = str(source or "")
    dst = str(dest or "")
    if not src or not dst:
        return False
    if not os.path.exists(src):
        _logger.error("源文件不存在: %s", src)
        return False
    if len(dst) > 250:
        _logger.error("目标路径过长 (%d 字符): %s...", len(dst), dst[:100])
        return False
    dest_dir = os.path.dirname(dst)
    if dest_dir:
        try:
            os.makedirs(dest_dir, exist_ok=True)
        except OSError as e:
            _logger.error("创建目标目录失败: %s: %s", dest_dir, e)
            return False
    if os.path.exists(dst) and not overwrite:
        _logger.warning("目标文件已存在,不覆盖: %s", dst)
        return False
    tmp = f"{dst}.part-{os.getpid()}"
    try:
        shutil.copy2(src, tmp)
        os.replace(tmp, dst)
        _logger.info("文件复制成功: %s -> %s", src, dst)
        return True
    except Exception as e:
        _logger.error("文件复制失败 %s -> %s: %s", src, dst, e)
        try:
            if os.path.exists(tmp):
                os.remove(tmp)          # 只清理本函数自己创建的临时文件
        except OSError:
            pass
        return False


def _remove_files_concurrent(file_specs: list, workers: int = 8,
                             mode: str = None) -> tuple:
    """并发删除一组 (path, size) 文件。返回 (removed_count, freed_bytes)。

    统一走 delete_paths:默认回收站,保护名单在入口内强制校验。
    并发/批量细节由入口负责(回收站模式一次批处理,永久模式线程池)。
    """
    if not file_specs:
        return 0, 0
    stats = delete_paths([fp for fp, _size in file_specs],
                         mode=mode, workers=workers)
    return stats["removed"], stats["freed"]


def _delete_collected(files: list, dirs_with_depth: list, root: Path,
                      parallel: bool = True, workers: int = 8,
                      skip=None) -> tuple:
    """把单遍扫描结果(files + dirs_with_depth)实际删除。

    快路径:大目录(>5000 文件)直接 shutil.rmtree(ignore_errors=True),
    C 实现的递归+rmdir 比 Python 循环快 2-3x。
    给了 skip 谓词时不能走快路径(rmtree 无法逐个跳过受保护子项)。
    """
    if not files and not dirs_with_depth:
        try:
            os.rmdir(root)
        except (PermissionError, OSError):
            pass
        return 0, 0

    # 大目录快路径(仅无 skip 过滤时可用)
    if len(files) > 5000 and skip is None:
        try:
            shutil.rmtree(root, ignore_errors=True)
        except Exception:
            pass
        return len(files), sum(s for _, s in files)

    # 小目录:并发删文件 + 按深度 rmdir
    # safe_remove_dir 的语义就是「永久删除」,因此显式传 permanent
    r, f = _remove_files_concurrent(
        files, workers=workers if parallel else 1, mode=DELETE_MODE_PERMANENT,
    )
    # 按深度降序排(os.rmdir 要求子目录先空)
    dirs_with_depth.sort(key=lambda x: x[1], reverse=True)
    if dirs_with_depth:
        if len(dirs_with_depth) <= 30 or not parallel:
            for d, _ in dirs_with_depth:
                try:
                    os.rmdir(d)
                except (PermissionError, OSError):
                    pass
        else:
            def _rm(spec):
                d, _ = spec
                try:
                    os.rmdir(d)
                except (PermissionError, OSError):
                    return False
                return True
            with ThreadPoolExecutor(max_workers=workers) as ex:
                list(ex.map(_rm, dirs_with_depth,
                            chunksize=max(1, len(dirs_with_depth) // 32)))
    try:
        os.rmdir(root)
    except (PermissionError, OSError):
        pass
    return r, f


def safe_remove_dir(path: Path, parallel: bool = True, workers: int = 8,
                    onerror=None, skip=None) -> tuple:
    """递归**永久**删除目录,返回 (removed, freed)。

    底层原语:对外请用统一入口 delete_path(默认回收站 + 强制保护校验)。

    P0 安全:可选 onerror 回调收到 (func, path, exc_info) — 用于 UI 层
    收集「哪些文件没删掉」给用户看。空回调走原有静默逻辑。
    skip: 可选谓词 skip(path) -> True 表示跳过该子项(受保护),
          给了 skip 就不走 shutil.rmtree 快路径,保证能逐个跳过。

    优化点:
    - 单遍扫描(_scan_for_deletion)同时收集文件和子目录(原版两次遍历)
    - >5000 文件走 shutil.rmtree(ignore_errors=True) 快路径(仅在无 skip 时)
    - parallel=True 时并发删文件,大目录从分钟级降到 10-30 秒
    - 小目录(<50 文件)自动走单线程,避免线程开销
    """
    if not path.exists():
        return 0, 0

    def _collect_onerror(func, p, exc):
        try:
            _logger.warning("safe_remove_dir 失败 func=%s path=%s exc=%s",
                            getattr(func, "__name__", str(func)), p, exc[1])
        except Exception:
            pass
        if onerror is not None:
            try:
                onerror(func, p, exc)
            except Exception:
                pass

    # 第一步:单遍扫描同时收集文件和子目录
    try:
        files, dirs_with_depth = _scan_for_deletion(
            path, cancel=None,
            workers=workers if parallel else 1,
            skip=skip,
        )
    except Exception:
        # 退回到 os.walk
        files = []
        dirs_with_depth = []
        try:
            for root, dirs, fnames in os.walk(path):
                for f in fnames:
                    fp = Path(root) / f
                    if skip is not None and skip(fp):
                        continue
                    try:
                        files.append((fp, fp.stat().st_size))
                    except Exception:
                        continue
                depth = root.replace(str(path), "").count(os.sep)
                for d in dirs:
                    dp = Path(root) / d
                    if skip is not None and skip(dp):
                        continue
                    dirs_with_depth.append((dp, depth + 1))
        except Exception:
            pass
    # 第二步:删除(把 _collect_onerror 透传到 shutil.rmtree,适用快路径)
    if len(files) > 5000 and skip is None:
        try:
            shutil.rmtree(path, onerror=_collect_onerror)
        except Exception as e:
            _logger.warning("shutil.rmtree 快路径异常: %s", e)
        # shutil.rmtree 不返回 (removed, freed),自己估算
        return len(files), sum(s for _, s in files)
    return _delete_collected(files, dirs_with_depth, path,
                             parallel=parallel, workers=workers, skip=skip)


def calculate_dir_size(path: Path, max_depth: int = 6) -> tuple:
    total = 0
    count = 0
    if not path.exists():
        return 0, 0

    # 单文件目标(例如 MEMORY.DMP、setupapi.dev.log、iconcache_*.db):
    # iterdir() 对文件会抛 NotADirectoryError,必须单独处理,
    # 否则这些清理项会一直报「0 字节」(看起来像扫到了却没东西可清)。
    if path.is_file():
        try:
            return path.stat().st_size, 1
        except OSError:
            return 0, 0

    def _walk(p: Path, depth: int):
        nonlocal total, count
        if depth > max_depth:
            return
        try:
            for entry in p.iterdir():
                try:
                    if entry.is_file() and not entry.is_symlink():
                        try:
                            total += entry.stat().st_size
                            count += 1
                        except OSError:
                            continue
                    elif entry.is_dir() and not entry.is_symlink():
                        _walk(entry, depth + 1)
                except (PermissionError, OSError):
                    continue
        except (PermissionError, OSError):
            return

    _walk(path, 0)
    return total, count


# ====================== 高性能 walk 工具 ======================

# 一律跳过的系统目录
_SKIP_DIRS = frozenset({
    "$Recycle.Bin", "System Volume Information", "$WinREAgent",
    "$RECYCLE.BIN", "Config.Msi", "MSOCache",
})


def _should_skip_dir(name: str) -> bool:
    return name in _SKIP_DIRS or name.startswith(".") and name in (".git", ".svn", ".hg")


def scandir_files(root: str, max_depth: int = 8,
                  extra_skip=None, cancel=None) -> list:
    """用 os.scandir 单线程遍历(比 os.walk 快 2-3 倍)。
    直接迭代 scandir() 迭代器,不 list() 化(省内存+省时)。
    返回 [(path, size, mtime), ...]
    cancel: 可选 threading.Event,用来随时停止。
    """
    results = []
    root_p = Path(root)
    if not root_p.exists():
        return results
    skip = frozenset(extra_skip) if extra_skip else frozenset()

    def _walk(p: Path, depth: int):
        if cancel is not None and cancel.is_set():
            return
        if depth > max_depth:
            return
        try:
            with os.scandir(p) as it:
                for entry in it:
                    if cancel is not None and cancel.is_set():
                        return
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            name = entry.name
                            if name in _SKIP_DIRS or name in skip:
                                continue
                            _walk(Path(entry.path), depth + 1)
                        elif entry.is_file(follow_symlinks=False):
                            try:
                                st = entry.stat(follow_symlinks=False)
                                results.append((entry.path, st.st_size, st.st_mtime))
                            except (PermissionError, OSError):
                                continue
                    except (PermissionError, OSError):
                        continue
        except (PermissionError, OSError):
            return

    _walk(root_p, 0)
    return results


def scandir_files_parallel(root: str, max_depth: int = 8,
                            extra_skip=None, cancel=None,
                            workers: int = None) -> list:
    """工作窃取式并行扫描:queue.Queue + N worker 线程。

    与旧的「每个一级子目录一个线程」相比,在非均衡树
    (比如 90% 文件集中在 node_modules) 上快 2-5x:
    - 旧版:9 个线程 1 个干活 8 个空转
    - 新版:N 个 worker 共享任务队列,自动负载均衡
    """
    if workers is None:
        workers = min(8, max(2, (os.cpu_count() or 4)))
    root_p = Path(root)
    if not root_p.exists():
        return []
    skip = frozenset(extra_skip) if extra_skip else frozenset()

    results = []
    results_lock = threading.Lock()
    q = queue.Queue()
    q.put((root_p, 0))

    def _scan(p: Path, depth: int):
        if cancel is not None and cancel.is_set():
            q.task_done()
            return
        if depth > max_depth:
            q.task_done()
            return
        local = []
        try:
            with os.scandir(p) as it:
                for entry in it:
                    if cancel is not None and cancel.is_set():
                        break
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            name = entry.name
                            if name in _SKIP_DIRS or name in skip:
                                continue
                            q.put((Path(entry.path), depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            try:
                                st = entry.stat(follow_symlinks=False)
                                local.append((entry.path, st.st_size, st.st_mtime))
                            except (PermissionError, OSError):
                                continue
                    except (PermissionError, OSError):
                        continue
        except (PermissionError, OSError):
            pass
        if local:
            with results_lock:
                results.extend(local)
        q.task_done()

    def _worker():
        while True:
            try:
                p, depth = q.get()
            except Exception:
                break
            if p is None:  # 哨兵:让 worker 退出
                q.task_done()
                break
            try:
                _scan(p, depth)
            except Exception:
                q.task_done()

    threads = []
    for _ in range(workers):
        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        threads.append(t)

    q.join()  # 等所有任务(包括递归子任务)都完成

    for _ in range(workers):
        q.put((None, None))  # 哨兵,让 worker 跳出循环
    for t in threads:
        t.join()

    return results


def _scan_for_deletion(root_p: Path, max_depth: int = 20,
                       cancel=None, workers: int = None,
                       skip=None) -> tuple:
    """单遍扫描:同时收集 (path, size) 和 (path, depth) 两个列表。

    旧 safe_remove_dir 要先 scandir_files_parallel 收集文件,
    再 os.walk(topdown=False) 收集目录 - 两次全遍历。
    本函数把两次合并为一次,大目录场景下省一半时间。

    skip: 可选谓词 skip(path) -> True 表示跳过该子项(含整棵子树)。

    返回 (files, dirs_with_depth):
      files: [(Path, int_size), ...]
      dirs_with_depth: [(Path, int_depth), ...]
    """
    if workers is None:
        workers = min(8, max(2, (os.cpu_count() or 4)))
    if not root_p.exists():
        return [], []
    skip_names = _SKIP_DIRS

    files = []
    dirs_out = []
    out_lock = threading.Lock()
    q = queue.Queue()
    q.put((root_p, 0))

    def _scan(p: Path, depth: int):
        if cancel is not None and cancel.is_set():
            q.task_done()
            return
        if depth > max_depth:
            q.task_done()
            return
        local_files = []
        local_dirs = []
        try:
            with os.scandir(p) as it:
                for entry in it:
                    if cancel is not None and cancel.is_set():
                        break
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name in skip_names:
                                continue
                            if skip is not None and skip(Path(entry.path)):
                                continue
                            sub = Path(entry.path)
                            local_dirs.append((sub, depth + 1))
                            q.put((sub, depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            if skip is not None and skip(Path(entry.path)):
                                continue
                            try:
                                st = entry.stat(follow_symlinks=False)
                                local_files.append((Path(entry.path), st.st_size))
                            except (PermissionError, OSError):
                                continue
                    except (PermissionError, OSError):
                        continue
        except (PermissionError, OSError):
            pass
        if local_files or local_dirs:
            with out_lock:
                files.extend(local_files)
                dirs_out.extend(local_dirs)
        q.task_done()

    def _worker():
        while True:
            try:
                p, depth = q.get()
            except Exception:
                break
            if p is None:
                q.task_done()
                break
            try:
                _scan(p, depth)
            except Exception:
                q.task_done()

    threads = []
    for _ in range(workers):
        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        threads.append(t)

    q.join()
    for _ in range(workers):
        q.put((None, None))
    for t in threads:
        t.join()

    return files, dirs_out


# SHFileOperationW 结构体(用 ctypes 调 Windows 原生 API 把文件移到回收站,
# 完全静默,不会弹 PowerShell 窗口,不会让前台窗口丢焦点)


def _path_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except (PermissionError, OSError):
        return 0


def _tree_stats(path: Path) -> tuple:
    """统计目录内的文件数与总字节(仅用于展示,不作为「已释放」)。"""
    files = 0
    total = 0
    for root, _dirs, names in os.walk(str(path), onerror=lambda _e: None):
        for name in names:
            try:
                total += os.path.getsize(os.path.join(root, name))
                files += 1
            except (PermissionError, OSError):
                continue
    return files, total


def _protected_children(target: Path, whitelist: dict) -> list:
    """目录内命中了保护名单的子项(回收站模式据此改为逐项删除)。"""
    hits = []
    for root, _dirs, names in os.walk(str(target), onerror=lambda _e: None):
        for name in names:
            child = os.path.join(root, name)
            if delete_block_reason(child, whitelist):
                hits.append(child)
    return hits


def _prune_empty_dirs(target: Path) -> None:
    """自底向上删掉空目录。

    回收站模式下空目录直接 rmdir —— 空目录进回收站没有意义,
    标准 §1.2 明确允许(r「空目录清理紧跟所在操作的策略」)。
    非空目录(还有受保护子项)会被系统拒绝,自然保留。
    """
    for root, _dirs, _names in os.walk(str(target), topdown=False):
        try:
            os.rmdir(root)
        except OSError:
            pass


def _recycle_tree(target: Path, whitelist: dict) -> dict:
    """回收站模式删目录:先筛出未受保护的子项批量入回收站,再清理空目录。"""
    stats = {"removed": 0, "recycled": 0, "skipped": 0, "errors": 0}
    files = []
    for root, _dirs, names in os.walk(str(target), onerror=lambda _e: None):
        for name in names:
            child = os.path.join(root, name)
            if delete_block_reason(child, whitelist):
                stats["skipped"] += 1
                continue
            files.append(child)
    if files:
        sizes = {f: _path_size(Path(f)) for f in files}
        _ok, failed = winapi.move_to_recycle_bin_batch(files)
        failed_set = {str(f) for f in failed}
        for f in files:
            if f in failed_set:
                stats["errors"] += 1
            else:
                stats["removed"] += 1
                stats["recycled"] += sizes[f]
    _prune_empty_dirs(target)
    return stats


def _purge_tree(target: Path, whitelist: dict) -> dict:
    """永久删除目录:逐文件校验保护名单,只统计真正删掉的字节。"""
    stats = {"removed": 0, "freed": 0, "skipped": 0, "errors": 0}
    for root, _dirs, names in os.walk(str(target), onerror=lambda _e: None):
        for name in names:
            child = Path(root) / name
            if delete_block_reason(str(child), whitelist):
                stats["skipped"] += 1
                continue
            size = _path_size(child)
            if safe_remove_file(child):
                stats["removed"] += 1
                stats["freed"] += size
            else:
                stats["errors"] += 1
                _logger.warning("永久删除失败 path=%s hint=%s",
                                child, locked_app_hint(str(child)))
    _prune_empty_dirs(target)
    return stats


def delete_one(path, *, policy=None, ctx=None) -> DeleteResult:
    """**唯一删除入口** —— 删单个文件或目录(目录递归)。

    policy: DeletePolicy.RECYCLE(默认) / DeletePolicy.PURGE
    ctx:    DeleteContext(白名单/档案/盘符/dry_run/日志回调)
    """
    if not isinstance(ctx, DeleteContext):
        ctx = DeleteContext()
    raw = str(path) if path else ""
    res = DeleteResult(path=raw, ok=False, method="blocked")
    reason = delete_block_reason(raw, ctx.whitelist)
    if reason:
        res.reason = reason
        res.method = "blocked"
        _logger.info("拒绝删除(受保护) path=%s reason=%s", raw, reason)
        return res
    target = Path(raw)
    if not target.exists() and not target.is_symlink():
        res.method = "skipped"
        res.reason = "路径不存在"
        return res

    use_policy = _resolve_policy(policy)
    if use_policy == DELETE_MODE_TRASH and not rules.trash_supported():
        _note_trash_unavailable()
        use_policy = DELETE_MODE_PERMANENT
    res.method = use_policy
    wl = ctx.whitelist
    is_dir = target.is_dir() and not target.is_symlink()
    try:
        if use_policy == DELETE_MODE_TRASH:
            if ctx.dry_run:
                files, total = _tree_stats(target) if is_dir else (1, _path_size(target))
                res.ok, res.removed, res.recycled = True, files, total
                res.reason = "dry-run"
                return res
            if is_dir:
                hits = _protected_children(target, wl)
                if hits:
                    # 目录里混着受保护文件:整目录不能进回收站,
                    # 改成逐项处理,受保护子项保留并计入 skipped。
                    _logger.info("目录含受保护子项,改为逐项移入回收站: %s(%d 项受保护)",
                                 target, len(hits))
                    stats = _recycle_tree(target, wl)
                    res.ok = stats["errors"] == 0
                    res.removed = stats["removed"]
                    res.recycled = stats["recycled"]
                    res.skipped = stats["skipped"]
                    res.errors = stats["errors"]
                    res.reason = "" if res.ok else "部分文件移入回收站失败"
                    return res
                files, total = _tree_stats(target)
                if winapi.move_to_recycle_bin(str(target)):
                    res.ok, res.removed, res.recycled = True, files, total
                else:
                    res.reason = "移入回收站失败"
                return res
            size = _path_size(target)
            if winapi.move_to_recycle_bin(str(target)):
                res.ok, res.removed, res.recycled = True, 1, size
            else:
                res.reason = "移入回收站失败"
            return res

        # ---- 永久删除:仅用户显式选择时走到这里 ----
        if ctx.dry_run:
            files, total = _tree_stats(target) if is_dir else (1, _path_size(target))
            res.ok, res.removed, res.freed = True, files, total
            res.reason = "dry-run"
            return res
        if is_dir:
            stats = _purge_tree(target, wl)
            res.ok = stats["errors"] == 0
            res.removed = stats["removed"]
            res.freed = stats["freed"]
            res.skipped = stats["skipped"]
            res.errors = stats["errors"]
            res.reason = "" if res.ok else "部分文件永久删除失败"
            return res
        size = _path_size(target)
        ok = safe_remove_file(target)
        res.ok = ok
        res.removed = 1 if ok else 0
        res.freed = size if ok else 0
        res.reason = "" if ok else "永久删除失败"
        return res
    except Exception as e:
        res.ok = False
        res.reason = f"删除异常: {e}"
        res.errors += 1
        _logger.warning("delete_one 异常 path=%s: %s", raw, e)
        return res


def delete_many(paths, *, policy=None, ctx=None) -> list:
    """**唯一删除入口(批量)** —— 返回逐条 DeleteResult(聚合由调用方做)。"""
    ctx = ctx if isinstance(ctx, DeleteContext) else DeleteContext()
    use_policy = _resolve_policy(policy)
    items = [str(p) for p in (paths or []) if p]
    results = []
    if not items:
        return results

    # 回收站模式 + 纯文件:一次 SHFileOperationW 处理全部路径(快 10x+)
    if use_policy == DELETE_MODE_TRASH and rules.trash_supported() and not ctx.dry_run:
        pending = []
        for raw in items:
            reason = delete_block_reason(raw, ctx.whitelist)
            if reason:
                results.append(DeleteResult(raw, False, "blocked", reason=reason))
                continue
            if not Path(raw).exists():
                results.append(DeleteResult(raw, False, "skipped", reason="路径不存在"))
                continue
            pending.append(raw)
        files = [p for p in pending if not Path(p).is_dir()]
        dirs = [p for p in pending if Path(p).is_dir()]
        if files:
            sizes = {p: _path_size(Path(p)) for p in files}
            _ok, failed = winapi.move_to_recycle_bin_batch(files)
            failed_set = {str(f) for f in failed}
            for p in files:
                if p in failed_set:
                    results.append(DeleteResult(p, False, "recycle",
                                                reason="移入回收站失败", errors=1))
                else:
                    results.append(DeleteResult(p, True, "recycle",
                                                removed=1, recycled=sizes[p]))
        for d in dirs:
            results.append(delete_one(d, policy=use_policy, ctx=ctx))
        return results

    for raw in items:
        results.append(delete_one(raw, policy=use_policy, ctx=ctx))
    return results


def _merge_delete_stats(stats: dict, res: dict, path) -> None:
    """把单路径结果累加进批量统计。"""
    stats["blocked"] = stats.get("blocked", 0)
    if res.get("ok"):
        stats["ok"] += 1
        stats["removed"] += res.get("removed", 0)
        stats["freed"] += res.get("freed", 0)
        stats["recycled"] += res.get("recycled", 0)
        stats["skipped"] += res.get("skipped", 0)
        stats["errors"] += res.get("errors", 0)
        return
    reason = res.get("reason", "")
    if reason in _PROTECT_SKIP_REASONS:
        stats["skipped"] += 1
        stats["blocked"] += 1
    elif res.get("method") == "skipped":
        stats["skipped"] += 1
    else:
        stats["errors"] += 1
        stats["failed"].append(str(path))


def delete_path(path, *, mode: str = None, whitelist: dict = None,
                onerror=None, dry_run: bool = False) -> dict:
    """兼容包装:单路径删除,返回 dict(内部统一走 delete_one)。

    保留 `mode=` / `whitelist=` 旧签名是为了让既有调用方与测试平滑过渡;
    语义与 delete_one 完全一致 —— whitelist 只增不减,不存在绕过硬保护的口子。
    dry_run=True 时只统计体量,不做任何删除。
    """
    res = delete_one(path, policy=mode,
                     ctx=DeleteContext(whitelist=whitelist, dry_run=dry_run))
    return res.as_dict()


def delete_paths(paths, *, mode: str = None, whitelist: dict = None,
                 workers: int = 8, dry_run: bool = False) -> dict:
    """兼容包装:批量删除,返回聚合 dict(内部统一走 delete_many)。"""
    stats = {"ok": 0, "mode": "", "removed": 0, "freed": 0, "recycled": 0,
             "skipped": 0, "blocked": 0, "errors": 0, "failed": []}
    use_policy = _resolve_policy(mode)
    if use_policy == DELETE_MODE_TRASH and not rules.trash_supported():
        _note_trash_unavailable()
        use_policy = DELETE_MODE_PERMANENT
    stats["mode"] = use_policy
    for res in delete_many(paths, policy=use_policy,
                           ctx=DeleteContext(whitelist=whitelist, dry_run=dry_run)):
        _merge_delete_stats(stats, res.as_dict(), res.path)
    return stats
