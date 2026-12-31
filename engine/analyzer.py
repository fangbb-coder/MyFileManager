"""
engine.analyzer —— 磁盘分析:大文件 / 文件夹大小 / 重复文件(零 tkinter 依赖)
=======================================================================

搬迁自 cleaner.py 的 Analyzer 类,原样搬入。
"""

import hashlib
import os
import threading
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from engine.disk import human_size
from engine.fs_ops import (
    _SKIP_DIRS, _is_reparse_dir, calculate_dir_size, scandir_files_parallel,
)


# ====================== 磁盘分析器 ======================


class Analyzer:
    """磁盘分析:大文件 / 文件夹大小 / 重复文件"""

    def __init__(self, log_callback=None, progress_callback=None):
        self.log = log_callback or print
        self.progress = progress_callback or (lambda *a, **kw: None)
        self._cancel = threading.Event()

    def cancel(self):
        self._cancel.set()

    # ----- 大文件 -----
    def find_large_files(self, root: str, min_size: int = 100 * 1024 * 1024,
                         top_n: int = 100, max_depth: int = 8,
                         min_mtime: float = 0,
                         ext_filter: set = None,
                         extra_skip: set = None) -> list:
        """扫描目录下所有大于 min_size 的文件,按大小降序返回 top_n。

        min_mtime:   只考虑 mtime >= 此值(epoch 秒,0 = 不过滤)
        ext_filter:  扩展名白名单 set(小写,带点,如 {'.mp4','.iso'}),None = 不过滤
        extra_skip:  额外要跳过的目录名 set
        """
        results = []
        root_p = Path(root)
        if not root_p.exists():
            self.log(f"[大文件] 路径不存在: {root}")
            return results
        ext_msg = f"扩展名 {sorted(ext_filter)} " if ext_filter else ""
        time_msg = f",{datetime.fromtimestamp(min_mtime):%Y-%m-%d} 后" if min_mtime else ""
        self.log(
            f"[大文件] 阶段 1/1:并行扫描 {root} (深度 {max_depth},{ext_msg}阈值 {human_size(min_size)}{time_msg})"
        )
        self.progress(0, "开始扫描...")
        try:
            files = scandir_files_parallel(
                str(root_p), max_depth=max_depth,
                extra_skip=extra_skip, cancel=self._cancel,
            )
        except Exception as e:
            self.log(f"[大文件] 扫描出错: {e}")
            files = []
        if self._cancel.is_set():
            self.log("[大文件] 用户取消")
            return results

        scanned = len(files)
        last_log = 0
        for idx, (path, size, mtime) in enumerate(files, 1):
            if self._cancel.is_set():
                self.log("[大文件] 用户取消")
                break
            if size < min_size:
                continue
            if min_mtime and mtime < min_mtime:
                continue
            if ext_filter:
                ext = os.path.splitext(path)[1].lower()
                if ext not in ext_filter:
                    continue
            results.append({"path": path, "size": size, "mtime": mtime})
            # 进度日志:每 5000 个文件
            if idx - last_log >= 5000:
                self.log(
                    f"  · 已扫 {idx}/{scanned} 个文件,发现 {len(results)} 个大文件"
                )
                last_log = idx
                self.progress(idx / max(scanned, 1), f"已扫 {idx}/{scanned},发现 {len(results)} 个")

        self.log(
            f"[大文件] 完成:共扫 {scanned} 个文件,发现 {len(results)} 个 ≥ {human_size(min_size)}"
        )
        results.sort(key=lambda x: x["size"], reverse=True)
        return results[:top_n]

    # ----- 文件夹大小 -----
    def find_large_dirs(self, root: str, top_n: int = 50, max_depth: int = 3,
                        extra_skip: set = None) -> list:
        """扫描目录下子文件夹大小,按大小降序返回 top_n。
        max_depth 是相对 root 的层级深度,避免无限递归。
        子目录大小计算用线程池并行。
        """
        results = []
        root_p = Path(root)
        if not root_p.exists():
            self.log(f"[文件夹] 路径不存在: {root}")
            return results
        self.log(f"[文件夹] 阶段 1/2:枚举 {root} 下的子目录(深度 {max_depth})")
        self.progress(0, "枚举子目录...")
        skip = frozenset(extra_skip) if extra_skip else frozenset()

        # 第一遍:列出所有子目录(用 scandandir 比 os.walk 快)
        subdirs = []
        try:
            def _enum_dirs(p: Path, depth: int):
                if self._cancel.is_set():
                    return
                if depth >= max_depth:
                    return
                try:
                    with os.scandir(p) as it:
                        for entry in it:
                            try:
                                if entry.is_dir(follow_symlinks=False):
                                    name = entry.name
                                    if name in _SKIP_DIRS or name in skip:
                                        continue
                                    sub_path = Path(entry.path)
                                    subdirs.append(sub_path)
                                    _enum_dirs(sub_path, depth + 1)
                            except (PermissionError, OSError):
                                continue
                except (PermissionError, OSError):
                    return

            _enum_dirs(root_p, 0)
        except Exception as e:
            self.log(f"[文件夹] 枚举出错: {e}")
        if self._cancel.is_set():
            self.log("[文件夹] 用户取消")
            return results

        self.log(f"[文件夹] 阶段 2/2:并行累计 {len(subdirs)} 个子目录的大小")
        total = len(subdirs)
        last_log = 0
        completed = [0]

        def _calc_size(d: Path) -> tuple:
            """算一个目录的大小,返回 (path, size, files) 或 None(失败/空)"""
            if self._cancel.is_set():
                return None
            try:
                s, c = calculate_dir_size(d, max_depth=6)
                completed[0] += 1
                if completed[0] % 20 == 0:
                    self.log(
                        f"  · 已分析 {completed[0]}/{total} 个目录 "
                        f"({len(results)} 个有内容)"
                    )
                    self.progress(
                        completed[0] / max(total, 1),
                        f"已分析 {completed[0]}/{total} 个目录"
                    )
                if s > 0:
                    return (str(d), s, c)
            except (PermissionError, OSError):
                pass
            return None

        # 并行算(8 线程)
        if subdirs:
            with ThreadPoolExecutor(max_workers=8) as ex:
                for r in ex.map(_calc_size, subdirs):
                    if self._cancel.is_set():
                        ex.shutdown(wait=False, cancel_futures=True)
                        break
                    if r:
                        results.append({"path": r[0], "size": r[1], "files": r[2]})

        self.log(f"[文件夹] 完成:共 {len(results)} 个有内容的目录")
        results.sort(key=lambda x: x["size"], reverse=True)
        return results[:top_n]

    # ----- 重复文件 -----
    # 三级哈希阈值(可在 __init__ 覆盖):
    HEAD_HASH_BYTES = 65536            # 头部预读字节数(64KB)
    LARGE_FILE_SKIP_HEAD = 100 * 1024 * 1024  # >100MB 跳过 head hash 直接走 MD5

    @staticmethod
    def _quick_hash(path, block_size: int = 65536) -> str:
        """快速 hash:头 64K + 尾 64K + size(用于大文件预筛,保留旧 API 兼容)。
        小于 256KB 的文件不建议用这个,直接走 _full_hash 即可。
        path 可以是 str 或 Path。
        """
        try:
            p_obj = Path(path) if not isinstance(path, Path) else path
            size = p_obj.stat().st_size
            h = hashlib.md5()
            h.update(f"{size}".encode())
            with open(p_obj, "rb") as f:
                # 头部
                head = f.read(block_size)
                h.update(head)
                # 中间
                if size > block_size * 3:
                    f.seek(size // 2)
                    mid = f.read(block_size)
                    h.update(mid)
                # 尾部
                if size > block_size:
                    f.seek(max(0, size - block_size))
                    tail = f.read(block_size)
                    h.update(tail)
            return h.hexdigest()
        except (PermissionError, OSError):
            return None

    @staticmethod
    def _full_hash(path) -> str:
        """完整 MD5,用于小文件(<= 256KB)或 quick hash 碰撞后再确认。"""
        try:
            p_obj = Path(path) if not isinstance(path, Path) else path
            h = hashlib.md5()
            with open(p_obj, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except (PermissionError, OSError):
            return None

    @staticmethod
    def _head_hash(path, n_bytes: int = 65536) -> str:
        """L2 head hash:仅读文件头部 n_bytes 字节(默认 64KB)算 SHA-1。
        用作"同 size 但内容不同"的预筛,绝大多数不同文件 head 已经不一致,
        可以省掉后续完整 MD5 的开销(典型 5-20x 加速)。
        小于 n_bytes 的文件会把整个文件读进去。
        返回 hex 字符串,失败返回 None(权限/IO 错误)。
        path 可以是 str 或 Path。
        """
        try:
            p_obj = Path(path) if not isinstance(path, Path) else path
            h = hashlib.sha1()
            with open(p_obj, "rb") as f:
                head = f.read(n_bytes)
                h.update(head)
            return h.hexdigest()
        except (PermissionError, OSError):
            return None

    def find_duplicates(self, root: str, min_size: int = 1024 * 1024,
                        max_depth: int = 6, top_n_groups: int = 100) -> list:
        """找重复文件:三级哈希策略。

        L1 按文件大小 size 分桶(size 不同必不重复)。
        L2 同 size 组内,小文件算 head 64KB 的 SHA-1(快速预筛)、
           大文件(>LARGE_FILE_SKIP_HEAD,默认 100MB)直接走完整 MD5。
        L3 对 head hash 相同的候选,逐一做完整 MD5 确认。

        返回 groups: [[{path,size}, ...], ...],按"组总大小 × (副本数-1)"降序,
        即"可释放空间"从大到小;返回结构与旧版完全兼容。
        """
        root_p = Path(root)
        if not root_p.exists():
            self.log(f"[重复] 路径不存在: {root}")
            return []
        self.log(
            f"[重复] 阶段 1/3:并行扫描 {root} 并按文件大小 size 分桶 "
            f"(深度 {max_depth},阈值 {human_size(min_size)})"
        )
        self.progress(0, "阶段 1/3:扫描并按 size 分桶...")

        # 第一遍:用 scandir_parallel 收集所有文件
        try:
            files = scandir_files_parallel(
                str(root_p), max_depth=max_depth, cancel=self._cancel,
            )
        except Exception as e:
            self.log(f"[重复] 阶段 1 出错: {e}")
            files = []
        if self._cancel.is_set():
            self.log("[重复] 用户取消")
            return []

        # 按 size 分桶
        size_buckets = {}
        scanned = len(files)
        for path, size, _mtime in files:
            if size < min_size:
                continue
            size_buckets.setdefault(size, []).append(path)

        # 过滤出 size 出现 >=2 的
        dup_sizes = {s: ps for s, ps in size_buckets.items() if len(ps) >= 2}
        cand_count = sum(len(v) for v in dup_sizes.values())
        self.log(
            f"[重复] 阶段 1 完成:扫描 {scanned} 个文件,发现 {len(size_buckets)} 个不同 size,"
            f"其中 {len(dup_sizes)} 个 size 有重复 → {cand_count} 个文件需进一步哈希"
        )
        if cand_count == 0:
            self.log("[重复] 没有 size 重复的文件,扫描结束")
            return []
        if self._cancel.is_set():
            return []

        # 第二遍:L2 head hash。
        #   - 文件 >100MB:直接完整 MD5(读 head 64K 反而是浪费 IO)
        #   - 其他:仅读 head 64K 算 SHA-1(快速剔除大量"同 size 不同内容"假阳性)
        self.log(
            f"[重复] 阶段 2/3:L2 head hash {cand_count} 个候选 "
            f"(>{human_size(self.LARGE_FILE_SKIP_HEAD)} 走完整 MD5,其他走 head 64K SHA-1)"
        )
        self.progress(0, f"阶段 2/3:head hash {cand_count} 个文件...")
        hash_buckets = {}  # hash -> [paths]
        idx = 0
        last_log = 0
        for size, paths in dup_sizes.items():
            for p in paths:
                if self._cancel.is_set():
                    self.log("[重复] 用户取消")
                    return []
                idx += 1
                pname = os.path.basename(p)
                if size > self.LARGE_FILE_SKIP_HEAD:
                    # 大文件:跳过 head hash,直接走完整 MD5
                    h = self._full_hash(p)
                else:
                    # 普通文件:head 64K SHA-1 预筛
                    h = self._head_hash(p, self.HEAD_HASH_BYTES)
                if h is None:
                    continue
                hash_buckets.setdefault(h, []).append(p)
                if idx - last_log >= 20:
                    self.log(
                        f"  · 阶段 2:head hash {idx}/{cand_count} "
                        f"({pname})"
                    )
                    last_log = idx
                    self.progress(
                        idx / max(cand_count, 1),
                        f"阶段 2:head hash {idx}/{cand_count}"
                    )

        # 过滤出 hash 出现 >=2 的(剩下的是"head 看起来一致"的真可疑)
        dup_h = {h: ps for h, ps in hash_buckets.items() if len(ps) >= 2}
        cand2 = sum(len(v) for v in dup_h.values())
        self.log(
            f"[重复] 阶段 2 完成:缩到 {cand2} 个文件 "
            f"({len(dup_h)} 组),还要做完整 MD5 确认"
        )
        if cand2 == 0:
            self.log("[重复] 第二遍无重复,扫描结束")
            return []
        if self._cancel.is_set():
            return []

        # 第三遍:L3 完整 MD5 确认(逐字节读,这是"是否是同一文件"的最终依据)
        self.log(
            f"[重复] 阶段 3/3:对 {cand2} 个文件做完整 MD5 哈希 "
            f"(逐字节读取,这是确认'同一个文件'的最终依据)"
        )
        self.progress(0, f"阶段 3/3:MD5 {cand2} 个文件...")
        groups = []
        idx = 0
        last_log = 0
        for h, paths in dup_h.items():
            md5_buckets = {}
            for p in paths:
                if self._cancel.is_set():
                    self.log("[重复] 用户取消")
                    return []
                idx += 1
                pname = os.path.basename(p)
                fh = self._full_hash(p)
                if fh is None:
                    continue
                md5_buckets.setdefault(fh, []).append(p)
                if idx - last_log >= 5:
                    self.log(
                        f"  · 阶段 3:MD5 {idx}/{cand2} "
                        f"({pname})"
                    )
                    last_log = idx
                    self.progress(
                        idx / max(cand2, 1),
                        f"阶段 3:MD5 {idx}/{cand2}"
                    )
            for fh, ps in md5_buckets.items():
                if len(ps) >= 2:
                    groups.append([{"path": str(p), "size": Path(p).stat().st_size} for p in ps])

        # 按组总大小降序
        groups.sort(key=lambda g: sum(x["size"] for x in g) * (len(g) - 1), reverse=True)
        total_waste = sum(
            group[0]["size"] * (len(group) - 1) for group in groups
        )
        self.log(
            f"[重复] 阶段 3 完成:共 {len(groups)} 个确认的重复组,"
            f"可释放 {human_size(total_waste)}"
        )
        return groups[:top_n_groups]
