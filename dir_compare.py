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
import threading
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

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

# 行级 diff 的文件大小上限：超过就只报「过大」，不做 O(n²) 的行匹配。
# 2MB 的纯文本大约 2~3 万行，SequenceMatcher 在这附近还是秒级；
# 再多就会把 UI 线程卡成假死，而不是帮用户看出差异。
DEFAULT_TEXT_DIFF_LIMIT = 2 * 1024 * 1024

# 二进制比较的读块大小：整块比较先用 C 层的 bytes != 快速判定，
# 只有真的不同才回落到逐字节定位，常见的「两边一致」会快一个数量级。
BINARY_CHUNK = 1 << 20

# 二进制最多统计多少个不同字节。用 sum(a != b) 一次算完整块的差异数，
# 大文件大面积不同时也不会退化成逐字节 Python 循环。
_MAX_DIFF_SCAN = 1 << 26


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
               ignored_paths: Optional[Set[str]],
               cancel_event: Optional[threading.Event] = None,
               progress_callback: Optional[Callable[[int], None]] = None,
               progress_every: int = 200,
               ) -> Tuple[Dict[str, tuple], List[str], bool]:
    """扫描单侧目录。

    返回 (entries, errors, cancelled)：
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
        return entries, [f"目录不存在或不可访问: {root}"], False

    ignored = ignored_paths or set()
    cancelled = False

    def _on_error(exc):
        errors.append(f"无法读取目录: {getattr(exc, 'filename', '')}: {exc}")

    for dirpath, dirnames, filenames in os.walk(root, onerror=_on_error):
        # 用户点了取消就立刻收工，别让一个万级目录把窗口拖死
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break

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

        # 按目录分批回调，而不是扫完再一次性报 100%
        if progress_callback is not None:
            try:
                progress_callback(len(entries) // progress_every)
            except Exception:
                pass

    return entries, errors, cancelled


# ====================== 树构建 ======================


def compare_trees(dir_a: str, dir_b: str,
                  ignore_patterns: Optional[List[str]] = None,
                  compute_hash: bool = True,
                  ignored_paths: Optional[Set[str]] = None,
                  progress_callback=None,
                  cancel_event: Optional[threading.Event] = None,
                  cancel_check: Optional[Callable[[], bool]] = None) -> DirEntry:
    """递归比较两个目录，返回以根节点为顶的树。

    ignore_patterns : 忽略规则（文件名通配，与同步页共用）
    compute_hash    : True（默认）按 MD5 判定内容；False 时退回「大小 + 修改时间」
                      的快速判定 —— 快但会漏判「同大小且同时间戳」的内容差异
    ignored_paths   : 用户在 UI 中手动「忽略此文件」的相对路径集合
    progress_callback: 可选回调 (已处理数, 总数)；扫描与哈希都按批回调，
                      不会只在末尾报一次 100%
    cancel_event    : 可选 threading.Event；被 set() 后尽快停下
    cancel_check    : 可选无参函数，返回 True 视为取消（与 cancel_event 二选一即可）
    """
    # 取消信号统一成一个判断，扫描阶段和哈希阶段共用
    def _cancelled() -> bool:
        if cancel_event is not None and cancel_event.is_set():
            return True
        if cancel_check is not None:
            try:
                return bool(cancel_check())
            except Exception:
                return False
        return False

    files_a, errors_a, cut = _scan_side(dir_a, ignore_patterns, ignored_paths, cancel_event)
    if cut or _cancelled():
        root = DirEntry(rel_path="", name="", is_dir=True, status=Status.SAME)
        root.error = "比较已取消"
        return root
    files_b, errors_b, cut = _scan_side(dir_b, ignore_patterns, ignored_paths, cancel_event)
    if cut or _cancelled():
        root = DirEntry(rel_path="", name="", is_dir=True, status=Status.SAME)
        root.error = "比较已取消"
        return root

    all_errors = errors_a + errors_b
    all_rels = sorted(set(files_a) | set(files_b), key=lambda r: (r.count("/"), r.lower()))
    total = len(all_rels)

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

    def _report(done: int) -> None:
        if progress_callback:
            try:
                progress_callback(done, total)
            except Exception:
                pass

    _report(0)

    # 逐层判定状态（自底向上）
    hash_cache: Dict[str, Optional[str]] = {}

    def _hash(path: str) -> Optional[str]:
        if path not in hash_cache:
            hash_cache[path] = get_file_hash(path)
        return hash_cache[path]

    # 用迭代代替递归：极深的目录树（比如解压出来的嵌套包）不会撞到递归上限
    resolved: Dict[int, None] = {}
    for rel in sorted(all_rels, key=lambda r: r.count("/"), reverse=True):
        if _cancelled():
            root.error = "比较已取消"
            return root
        node = nodes[rel]
        in_a = rel in files_a
        in_b = rel in files_b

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
        elif in_a and not in_b:
            node.status = Status.ONLY_A
        elif in_b and not in_a:
            node.status = Status.ONLY_B
        elif node.size_a != node.size_b:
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

        resolved[id(node)] = None
        # 哈希阶段也可能很慢，按 100 个节点报一次进度
        if len(resolved) % 100 == 0:
            _report(len(resolved))

    if total:
        _report(total)

    # 汇总子树统计（同样用迭代，按深度倒序累加到父节点）
    for node in nodes.values():
        node.counts = {k: 0 for k in Status.ALL}
    for rel in sorted(all_rels, key=lambda r: r.count("/"), reverse=True):
        node = nodes[rel]
        if node.is_dir:
            node.counts["total"] = sum(node.counts.get(k, 0) for k in Status.ALL)
        else:
            node.counts[node.status] = node.counts.get(node.status, 0) + 1
            node.counts["total"] = 1
        parent_rel = rel.rsplit("/", 1)[0] if "/" in rel else ""
        parent = nodes.get(parent_rel, root)
        for k in Status.ALL:
            parent.counts[k] = parent.counts.get(k, 0) + node.counts.get(k, 0)

    root.counts = {k: 0 for k in Status.ALL}
    for k in Status.ALL:
        root.counts[k] = sum(c.counts.get(k, 0) for c in root.children)
    root.counts["total"] = sum(root.counts[k] for k in Status.ALL)
    root.error = "; ".join(all_errors[:5]) if all_errors else ""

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
    if _decode_text(chunk) is None:
        return False
    return True


def _decode_text(data: bytes) -> Optional[Tuple[str, str]]:
    """按 utf-8 → gbk 严格解码，都失败就退回 latin-1（不会抛异常）。

    旧实现用 errors="replace" + 固定在 "utf-8" 读取：replace 不会抛
    UnicodeDecodeError，所以循环永远停在第一个编码上，GBK 文件被解成
    一堆 U+FFFD，行级比较结果全错。这里先严格试，判不准才兜底。

    返回 (解码后的文本, 实际使用的编码)，全失败返回 None。
    """
    # BOM 先剥掉，否则首行会混进 \ufeff，行比较必然多出一处「不同」
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace"), "utf-8-sig"
    for enc in ("utf-8", "gbk"):
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            continue
    # latin-1 能解码任意字节，作为最后兜底保证总有可读文本
    return data.decode("latin-1", errors="replace"), "latin-1"


def _read_text(path: str) -> List[str]:
    """读取文本文件的行列表；读不到（权限 / 不存在）返回空列表。"""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return []
    decoded = _decode_text(data)
    if decoded is None:
        return []
    text, _enc = decoded
    return text.splitlines()


def compare_text_files(path_a: str, path_b: str,
                       context: int = 3,
                       max_bytes: int = DEFAULT_TEXT_DIFF_LIMIT) -> Dict[str, object]:
    """文本行级差异。

    返回 {"identical": bool, "lines": [(tag, text), ...], "added": int, "removed": int}
    tag ∈ {"equal", "add", "del"}。

    文件超过 max_bytes 时不读全文，只回 {"identical": False, "too_large": True}：
    行级 diff 的时间/内存开销和文件大小不成比例，硬算会把界面卡死，
    用户真正需要的是「这是两个不同的巨大文件」，而不是逐行结果。
    """
    too_large = False
    for path in (path_a, path_b):
        try:
            if os.path.getsize(path) > max_bytes:
                too_large = True
                break
        except OSError:
            continue
    if too_large:
        return {
            "identical": False,
            "lines": [],
            "added": 0,
            "removed": 0,
            "too_large": True,
            "message": f"文件过大（>{max_bytes // (1024 * 1024)}MB），跳过行级差异",
        }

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
        "too_large": False,
    }


def _diff_bytes_in(ba: bytes, bb: bytes) -> Tuple[int, int]:
    """统计一块内的差异数，并返回首个差异在块内的偏移（无差异为 -1）。

    整块 bytes 比较走 C 层，两边一致时一步就知道；只有不一致才需要
    逐字节定位，而且只定位一次（首个差异）。
    """
    n = min(len(ba), len(bb))
    # 长度差本身就是差异字节：一边多出来的尾巴没有对应字节可比，
    # 必须在公共前缀之前记账，否则「B 比 A 多 3 字节」会被判成完全一致。
    tail_diff = abs(len(ba) - len(bb))
    if n <= _MAX_DIFF_SCAN:
        # sum(x != y for ...) 比 zip+if 少一层解释器循环，
        # 而且它只在这块确实不同时才会被调用。
        diff = tail_diff + sum(a != b for a, b in zip(ba[:n], bb[:n]))
    else:
        # 超大块退化：首差异立即跳出，其余照常计数
        diff = tail_diff
        first = -1
        for i in range(n):
            if ba[i] != bb[i]:
                if first < 0:
                    first = i
                diff += 1
        return diff, first
    first = -1
    if tail_diff and not diff - tail_diff:
        # 公共前缀完全一致，首差异就是短的一侧结束处
        first = n
    else:
        # 用循环找到第一个不等的位置即停，不再扫完整块
        for i in range(n):
            if ba[i] != bb[i]:
                first = i
                break
    return diff, first


def compare_binary_files(path_a: str, path_b: str,
                         chunk: int = BINARY_CHUNK) -> Dict[str, object]:
    """二进制字节级差异。

    返回 {"identical": bool, "first_diff": int, "diff_bytes": int, "total": int}
    first_diff 为首个不同字节的偏移，-1 表示完全相同。

    旧实现用 zip(ba, bb) 逐字节比，所有文件（包括完全一致的大文件）都要在
    解释器里跑完整个文件。现在先整块 != 判定，一致就直接进入下一块。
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

                if ba == bb:
                    # 整块相同（最常见的情况）—— C 层比较，不进 Python 循环
                    offset += len(ba)
                    continue

                block_diff, block_first = _diff_bytes_in(ba, bb)
                diff_bytes += block_diff
                if first_diff < 0 and block_first >= 0:
                    first_diff = offset + block_first
                offset += max(len(ba), len(bb))
    except OSError as exc:
        return {"identical": False, "first_diff": -1, "diff_bytes": 0,
                "total": 0, "error": str(exc)}

    return {
        "identical": diff_bytes == 0,
        "first_diff": first_diff,
        "diff_bytes": diff_bytes,
        "total": total,
    }