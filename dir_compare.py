"""目录树比较引擎 —— Beyond Compare 风格的文件夹比较核心。

与 `file_sync.compare_directories`（扁平文件清单）的区别：
本模块产出**递归的目录树**，包含目录节点、错误计数、子树差异计数，
供 UI 做左右对称的三栏对齐展示。

对外接口：
  compare_trees(dir_a, dir_b, ...)  -> DirEntry 根节点（可展开的树）
  summarize(entry)                 -> 各状态文件计数
  compare_text_files(a, b)         -> 文本行级差异
  compare_binary_files(a, b)       -> 二进制字节差异
  is_text_file(path)               -> 是否按文本比较
"""

from __future__ import annotations

import difflib
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from fm_utils import get_file_hash, should_ignore_file

# ====================== 差异状态 ======================


class Status:
    """差异状态常量。字符串字面量，便于直接落库 / 传 UI。"""

    SAME = "same"
    DIFFERENT = "different"
    ONLY_A = "only_a"        # 仅左侧存在
    ONLY_B = "only_b"        # 仅右侧存在
    ERROR = "error"          # 无法读取 / 权限不足

    ALL = (SAME, DIFFERENT, ONLY_A, ONLY_B, ERROR)


STATUS_LABELS = {
    Status.SAME: "相同",
    Status.DIFFERENT: "内容不同",
    Status.ONLY_A: "仅左侧",
    Status.ONLY_B: "仅右侧",
    Status.ERROR: "错误",
}


@dataclass
class DirEntry:
    """比较树中的一个节点（文件或目录）。"""

    rel_path: str          # 相对路径，根为 ""
    name: str              # 显示名
    is_dir: bool
    status: str = Status.SAME
    path_a: str = ""       # 左侧绝对路径（不存在则为空）
    path_b: str = ""       # 右侧绝对路径
    size_a: int = 0
    size_b: int = 0
    mtime_a: float = 0.0
    mtime_b: float = 0.0
    error: str = ""        # 无法读取时的原因
    children: List["DirEntry"] = field(default_factory=list)
    counts: Dict[str, int] = field(default_factory=dict)   # 子树统计（仅目录）

    @property
    def is_identical(self) -> bool:
        return self.status == Status.SAME

    def walk(self):
        """深度优先遍历（含自身）。"""
        yield self
        for child in self.children:
            yield from child.walk()

    def diff_count(self) -> int:
        """子树内的差异文件数（相同的不计）。"""
        return sum(
            self.counts.get(k, 0)
            for k in (Status.DIFFERENT, Status.ONLY_A, Status.ONLY_B, Status.ERROR)
        )


# ====================== 扫描 ======================


def _scan_side(root: str, ignore_patterns: Optional[List[str]],
               ignored_paths: Optional[Set[str]]) -> Tuple[Dict[str, tuple], List[str]]:
    """扫描单侧目录。

    返回 (entries, errors)：
      entries[rel_path] = (is_dir, abs_path, size, mtime)
      errors 为无法读取的目录 / 文件说明列表。
    相对路径统一用 "/" 分隔，根目录记为 ""。
    """
    entries: Dict[str, tuple] = {}
    errors: List[str] = []

    # 忽略规则允许直接传字符串（"*.tmp, *.bak"），统一解析成列表
    if isinstance(ignore_patterns, str):
        ignore_patterns = [p.strip() for p in ignore_patterns.split(",") if p.strip()]

    if not root or not os.path.isdir(root):
        return entries, [f"目录不存在或不可访问: {root}"]

    ignored = ignored_paths or set()

    def _on_error(exc):
        errors.append(f"无法读取目录: {getattr(exc, 'filename', '')}: {exc}")

    for dirpath, dirnames, filenames in os.walk(root, onerror=_on_error):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")

        # 目录级忽略
        dirnames[:] = [
            d for d in dirnames
            if not should_ignore_file(os.path.join(dirpath, d), ignore_patterns)
            and (f"{rel_dir}/{d}" if rel_dir else d) not in ignored
        ]

        if rel_dir:
            entries[rel_dir] = (True, dirpath, 0, 0.0)

        for fname in filenames:
            full = os.path.join(dirpath, fname)
            rel = f"{rel_dir}/{fname}" if rel_dir else fname
            if should_ignore_file(full, ignore_patterns) or rel in ignored:
                continue
            try:
                st = os.stat(full)
                entries[rel] = (False, full, st.st_size, st.st_mtime)
            except OSError as exc:
                entries[rel] = (False, full, -1, 0.0)
                errors.append(f"无法读取文件: {full}: {exc}")

    return entries, errors


# ====================== 树构建 ======================


def compare_trees(dir_a: str, dir_b: str,
                  ignore_patterns: Optional[List[str]] = None,
                  compute_hash: bool = True,
                  ignored_paths: Optional[Set[str]] = None,
                  progress_callback=None) -> DirEntry:
    """递归比较两个目录，返回以根节点为顶的树。

    ignore_patterns : 忽略规则（文件名通配，与同步页共用）
    compute_hash    : True（默认）按 MD5 判定内容；False 时退回「大小 + 修改时间」
                      的快速判定 —— 快但会漏判「同大小且同时间戳」的内容差异
    ignored_paths   : 用户在 UI 中手动「忽略此文件」的相对路径集合
    progress_callback: 可选回调 (已处理数, 总数)
    """
    files_a, errors_a = _scan_side(dir_a, ignore_patterns, ignored_paths)
    files_b, errors_b = _scan_side(dir_b, ignore_patterns, ignored_paths)

    all_errors = errors_a + errors_b
    all_rels = sorted(set(files_a) | set(files_b), key=lambda r: (r.count("/"), r.lower()))

    nodes: Dict[str, DirEntry] = {}
    for rel in all_rels:
        info_a = files_a.get(rel)
        info_b = files_b.get(rel)
        is_dir = bool(info_a and info_a[0]) or bool(info_b and info_b[0])
        name = rel.rsplit("/", 1)[-1] if rel else ""
        node = DirEntry(
            rel_path=rel,
            name=name,
            is_dir=is_dir,
            path_a=info_a[1] if info_a else "",
            path_b=info_b[1] if info_b else "",
            size_a=info_a[2] if info_a else 0,
            size_b=info_b[2] if info_b else 0,
            mtime_a=info_a[3] if info_a else 0.0,
            mtime_b=info_b[3] if info_b else 0.0,
        )
        if info_a and info_a[2] == -1:
            node.status = Status.ERROR
            node.error = "无法读取左侧文件"
        elif info_b and info_b[2] == -1:
            node.status = Status.ERROR
            node.error = "无法读取右侧文件"
        nodes[rel] = node

    # 挂父子关系
    root = DirEntry(rel_path="", name="", is_dir=True, status=Status.SAME)
    for rel in all_rels:
        node = nodes[rel]
        parent_rel = rel.rsplit("/", 1)[0] if "/" in rel else ""
        parent = nodes.get(parent_rel, root)
        parent.children.append(node)
    for node in nodes.values():
        node.children.sort(key=lambda c: (not c.is_dir, c.name.lower()))

    # 逐层判定状态（自底向上）
    hash_cache: Dict[str, Optional[str]] = {}

    def _hash(path: str) -> Optional[str]:
        if path not in hash_cache:
            hash_cache[path] = get_file_hash(path)
        return hash_cache[path]

    def _resolve(node: DirEntry) -> None:
        for child in node.children:
            _resolve(child)

        if node.rel_path == "":
            node.status = Status.SAME
            return

        in_a = node.rel_path in files_a
        in_b = node.rel_path in files_b

        if node.is_dir:
            if in_a and not in_b:
                node.status = Status.ONLY_A
            elif in_b and not in_a:
                node.status = Status.ONLY_B
            else:
                # 目录本身没有内容可比，状态由子项决定：
                # 任一子项不同（含仅左/仅右/错误）→ 该目录标记为「内容不同」
                node.status = (Status.SAME if all(
                    c.status == Status.SAME for c in node.children) else Status.DIFFERENT)
            return

        if in_a and not in_b:
            node.status = Status.ONLY_A
            return
        if in_b and not in_a:
            node.status = Status.ONLY_B
            return

        if node.size_a != node.size_b:
            node.status = Status.DIFFERENT
        elif compute_hash:
            # 只看内容，不看时间戳：内容未变即视为相同。
            # 这一步是「比较结果准确」的关键 —— 同一秒内写出的同大小文件
            # 时间戳会完全一致，只看时间必然误判。
            node.status = (Status.SAME if _hash(node.path_a) == _hash(node.path_b)
                           else Status.DIFFERENT)
        elif node.mtime_a != node.mtime_b:
            node.status = Status.DIFFERENT
        else:
            node.status = Status.SAME

    _resolve(root)

    # 汇总子树统计
    def _summarize(node: DirEntry) -> Dict[str, int]:
        counts = {k: 0 for k in Status.ALL}
        for child in node.children:
            if child.is_dir:
                child_counts = _summarize(child)
                for k, v in child_counts.items():
                    if k in counts:
                        counts[k] += v
            else:
                counts[child.status] = counts.get(child.status, 0) + 1
        counts["total"] = sum(counts[k] for k in Status.ALL)
        node.counts = counts
        return counts

    _summarize(root)
    root.error = "; ".join(all_errors[:5]) if all_errors else ""

    if progress_callback:
        try:
            progress_callback(len(all_rels), len(all_rels))
        except Exception:
            pass

    return root


# ====================== 统计 ======================


def summarize(entry: DirEntry) -> Dict[str, int]:
    """汇总整棵树的各状态文件数。"""
    counts = {k: 0 for k in Status.ALL}
    for node in entry.walk():
        if node.is_dir or node.rel_path == "":
            continue
        counts[node.status] = counts.get(node.status, 0) + 1
    counts["total"] = sum(counts[k] for k in Status.ALL)
    counts["errors"] = counts.get(Status.ERROR, 0)
    return counts


# ====================== 文件内容比较 ======================


def is_text_file(path: str, probe_bytes: int = 4096) -> bool:
    """粗判是否为文本文件：读前 4KB，含 NUL 字节则视为二进制。"""
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(probe_bytes)
    except OSError:
        return False
    if b"\x00" in chunk:
        return False
    try:
        chunk.decode("utf-8")
    except UnicodeDecodeError:
        # 非 UTF-8 但无 NUL，可能是 GBK 等单字节编码，仍按文本处理
        try:
            chunk.decode("gbk")
        except UnicodeDecodeError:
            return False
    return True


def _read_text(path: str) -> List[str]:
    """按 UTF-8 / GBK 依次尝试解码，失败返回空列表。"""
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            with open(path, "r", encoding=enc, errors="replace") as fh:
                return fh.read().splitlines()
        except OSError:
            return []
    return []


def compare_text_files(path_a: str, path_b: str,
                       context: int = 3) -> Dict[str, object]:
    """文本行级差异。

    返回 {"identical": bool, "lines": [(tag, text), ...], "added": int, "removed": int}
    tag ∈ {"equal", "add", "del"}。
    """
    lines_a = _read_text(path_a)
    lines_b = _read_text(path_b)

    result_lines: List[Tuple[str, str]] = []
    added = removed = 0
    matcher = difflib.SequenceMatcher(None, lines_a, lines_b)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for line in lines_a[i1:i2]:
                result_lines.append(("equal", line))
        elif tag == "delete":
            for line in lines_a[i1:i2]:
                result_lines.append(("del", line))
                removed += 1
        elif tag == "insert":
            for line in lines_b[j1:j2]:
                result_lines.append(("add", line))
                added += 1
        else:  # replace
            for line in lines_a[i1:i2]:
                result_lines.append(("del", line))
                removed += 1
            for line in lines_b[j1:j2]:
                result_lines.append(("add", line))
                added += 1

    return {
        "identical": added == 0 and removed == 0,
        "lines": result_lines,
        "added": added,
        "removed": removed,
    }


def compare_binary_files(path_a: str, path_b: str,
                         chunk: int = 1 << 20) -> Dict[str, object]:
    """二进制字节级差异。

    返回 {"identical": bool, "first_diff": int, "diff_bytes": int, "total": int}
    first_diff 为首个不同字节的偏移，-1 表示完全相同。
    """
    first_diff = -1
    diff_bytes = 0
    total = 0
    try:
        with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
            offset = 0
            while True:
                ba = fa.read(chunk)
                bb = fb.read(chunk)
                if not ba and not bb:
                    break
                total = max(total, offset + max(len(ba), len(bb)))
                if len(ba) != len(bb):
                    diff_bytes += abs(len(ba) - len(bb))
                    if first_diff < 0:
                        first_diff = offset + min(len(ba), len(bb))
                for i, (x, y) in enumerate(zip(ba, bb)):
                    if x != y:
                        diff_bytes += 1
                        if first_diff < 0:
                            first_diff = offset + i
                offset += len(ba)
    except OSError as exc:
        return {"identical": False, "first_diff": -1, "diff_bytes": 0,
                "total": 0, "error": str(exc)}

    return {
        "identical": diff_bytes == 0,
        "first_diff": first_diff,
        "diff_bytes": diff_bytes,
        "total": total,
    }
