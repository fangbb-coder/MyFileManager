"""
engine.fs_ops —— 高性能遍历与删除(零 tkinter 依赖)
=================================================

搬迁自 cleaner.py 的「高性能 walk 工具」段与删除相关函数
(_policy_value / safe_remove_file / _remove_files_concurrent /
 _dir_size_quiet / _delete_collected / safe_remove_dir / calculate_dir_size)。
按依赖方向重排:遍历工具在前、删除在后。
"""

import os
import queue
import shutil
import threading
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from engine.targets import DELETE_POLICY, PROTECTED_NAMES

# delete_path 依赖 scanner.should_clean 与 winapi.move_to_recycle_bin,
# 放在函数内导入以避免 engine 内部循环 import。
from engine.constants import _logger

# ====================== 高性能 walk 工具 ======================



_SKIP_DIRS = frozenset({
    "$Recycle.Bin", "System Volume Information", "$WinREAgent",
    "$RECYCLE.BIN", "Config.Msi", "MSOCache",
    # T1FIX(P3):_should_skip_dir 以前定义了却从没被调用,于是 .git / node_modules
    # 在大文件 / 文件夹大小扫描时被白扫一遍。VCS 元数据与依赖树不是用户
    # 「大文件」的决策对象,直接排除。
    ".git", ".svn", ".hg", "node_modules", "__pycache__", ".venv",
})



_FILE_ATTRIBUTE_REPARSE_POINT = 0x400

def _is_reparse_dir(entry) -> bool:
    """判断 scandir 条目是否是目录联接 / 重解析点(应跳过)。

    T1FIX(P2-4):entry.is_dir(follow_symlinks=False) 对 junction 仍返回 True
    (junction 不是 symlink)。Windows 的 AppData\Local\Application Data 正是
    指回自身的兼容性 junction,不跳过会把同一棵树重复遍历、体积重复统计。
    """
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        return bool(getattr(st, "st_file_attributes", 0)
                    & _FILE_ATTRIBUTE_REPARSE_POINT)
    except (OSError, AttributeError):
        return False


def _should_skip_dir(name: str) -> bool:
    return name in _SKIP_DIRS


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
                            # T1FIX(P2-4):junction / 重解析点跳过
                            if _is_reparse_dir(entry):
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
                            # T1FIX(P2-4):junction / 重解析点跳过
                            if _is_reparse_dir(entry):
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
                       cancel=None, workers: int = None) -> tuple:
    """单遍扫描:同时收集 (path, size) 和 (path, depth) 两个列表。

    旧 safe_remove_dir 要先 scandir_files_parallel 收集文件,
    再 os.walk(topdown=False) 收集目录 - 两次全遍历。
    本函数把两次合并为一次,大目录场景下省一半时间。

    返回 (files, dirs_with_depth):
      files: [(Path, int_size), ...]
      dirs_with_depth: [(Path, int_depth), ...]
    """
    if workers is None:
        workers = min(8, max(2, (os.cpu_count() or 4)))
    if not root_p.exists():
        return [], []
    skip = _SKIP_DIRS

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
                            if entry.name in skip:
                                continue
                            # T1FIX(P2-4):junction / 重解析点跳过
                            if _is_reparse_dir(entry):
                                continue
                            sub = Path(entry.path)
                            local_dirs.append((sub, depth + 1))
                            q.put((sub, depth + 1))
                        elif entry.is_file(follow_symlinks=False):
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


# ====================== 删除操作 ======================



def _policy_value(policy) -> str:
    """把 DeletePolicy / 字符串统一成 'recycle' / 'purge'。"""
    if policy is None:
        policy = DELETE_POLICY
    value = getattr(policy, "value", policy)
    return "recycle" if value == "recycle" else "purge"


def safe_remove_file(path: Path, policy=None, whitelist: dict = None) -> bool:
    """删除单文件。**默认走回收站**(policy 取 DELETE_POLICY)。

    NTFS 上 chmod 几乎无效,直接放弃 chmod 回退以省一次 syscall。
    需要永久删除时显式传 policy=DeletePolicy.PURGE。
    """
    from engine.cleaner import delete_path
    return delete_path(path, policy=policy, is_dir=False, whitelist=whitelist)


def _remove_files_concurrent(file_specs: list, workers: int = 8) -> tuple:
    """并发删除一组 (path, size) 文件。返回 (removed_count, freed_bytes)。

    用 ThreadPoolExecutor 并发,Windows 上对大量小文件有显著加速(2-6x)。
    """
    if not file_specs:
        return 0, 0
    removed = 0
    freed = 0
    # 用共享 list 收集结果(线程安全,因为只 append 数字)
    results = []
    # 退避:小批量(<= 50) 走单线程,避免线程开销反而变慢
    if len(file_specs) <= 50:
        for fp, size in file_specs:
            if safe_remove_file(fp):
                results.append(size)
    else:
        def _del(spec):
            fp, size = spec
            return size if safe_remove_file(fp) else 0
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for sz in ex.map(_del, file_specs, chunksize=max(1, len(file_specs) // (workers * 4))):
                if sz:
                    results.append(sz)
    removed = len(results)
    freed = sum(results)
    return removed, freed


def _dir_size_quiet(path) -> int:
    """静默统计目录体积,失败返回 0(用于删除前后差额对比)。"""
    try:
        return calculate_dir_size(Path(path))[0]
    except Exception:
        return 0


def _delete_collected(files: list, dirs_with_depth: list, root: Path,
                      parallel: bool = True, workers: int = 8,
                      policy=None, remove_root: bool = False) -> tuple:
    """把单遍扫描结果(files + dirs_with_depth)实际删除。

    快路径:大目录(>5000 文件)直接 shutil.rmtree(ignore_errors=True),
    C 实现的递归+rmdir 比 Python 循环快 2-3x。

    T1FIX(P2-3):快路径以前无论成功与否都 `return len(files), sum(...)`,
    权限不足整目录没删掉时报告仍显示「释放 3.2 GB」。现在按「删除前后目录
    体积差额」报告真实释放量。

    T1FIX(P3):remove_root 默认 False —— 清理空目录时不再顺手把目标目录本体
    rmdir 掉(Recent / Office 这类目录需要存在)。
    """
    before_size = _dir_size_quiet(root) if Path(root).exists() else 0

    if not files and not dirs_with_depth:
        if remove_root:
            try:
                os.rmdir(root)
            except (PermissionError, OSError):
                pass
        return 0, 0

    # 大目录快路径(只在无白名单时调用,_safe_remove_dir_with_whitelist 走慢路径)
    if len(files) > 5000:
        try:
            shutil.rmtree(root, ignore_errors=True)
        finally:
            after_size = _dir_size_quiet(root) if Path(root).exists() else 0
            freed = max(0, before_size - after_size)
            if before_size > 0:
                removed = int(round(len(files) * (freed / before_size)))
            else:
                removed = 0 if Path(root).exists() else len(files)
            return removed, freed

    # 小目录:并发删文件 + 按深度 rmdir
    r, f = _remove_files_concurrent(files, workers=workers if parallel else 1)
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
    # T1FIX(P3):不删目标目录本体,只清空内容
    if remove_root:
        try:
            os.rmdir(root)
        except (PermissionError, OSError):
            pass
    return r, f


def safe_remove_dir(path: Path, parallel: bool = True, workers: int = 8,
                    onerror=None) -> tuple:
    """递归删除目录,返回 (removed, freed)。

    P0 安全:可选 onerror 回调收到 (func, path, exc_info) — 用于 UI 层
    收集「哪些文件没删掉」给用户看。空回调走原有静默逻辑。

    优化点:
    - 单遍扫描(_scan_for_deletion)同时收集文件和子目录(原版两次遍历)
    - >5000 文件走 shutil.rmtree(ignore_errors=True) 快路径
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
        )
    except Exception:
        # 退回到 os.walk
        files = []
        dirs_with_depth = []
        try:
            for root, dirs, fnames in os.walk(path):
                for f in fnames:
                    fp = Path(root) / f
                    try:
                        files.append((fp, fp.stat().st_size))
                    except Exception:
                        continue
                depth = root.replace(str(path), "").count(os.sep)
                for d in dirs:
                    dirs_with_depth.append((Path(root) / d, depth + 1))
        except Exception:
            pass
    # 第二步:删除(把 _collect_onerror 透传到 shutil.rmtree,适用快路径)
    if len(files) > 5000:
        before_fast = _dir_size_quiet(path)
        try:
            shutil.rmtree(path, onerror=_collect_onerror)
        except Exception as e:
            _logger.warning("shutil.rmtree 快路径异常: %s", e)
        # T1FIX(P2-3):不返回 (removed, freed),按删除前后真实体积差额报告,
        # 而不是把「计划删的」当成「已经删掉的」。
        after = _dir_size_quiet(path) if path.exists() else 0
        freed = max(0, before_fast - after)
        if before_fast > 0:
            removed = int(round(len(files) * (freed / before_fast)))
        else:
            removed = 0 if path.exists() else len(files)
        return removed, freed
    return _delete_collected(files, dirs_with_depth, path,
                             parallel=parallel, workers=workers)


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
