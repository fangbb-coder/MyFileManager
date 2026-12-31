"""一次性把 T1 修复写进 cleaner.py（幂等：已存在的改动会跳过）。

为什么用脚本而不是逐段 edit：cleaner.py 曾被并行写入整文件覆盖，
逐段 edit 在半途被覆盖会留下「改了一半」的坏状态。这里所有替换
先在内存里做完、校验锚点命中数量，再一次性写盘。
"""
import io
import re
import sys
from pathlib import Path

P = Path("cleaner.py")
src = P.read_text(encoding="utf-8")
orig = src
applied = []
skipped = []


def sub(anchor, new, name, count=1):
    global src
    if new in src:
        skipped.append(name)
        return
    n = src.count(anchor)
    if n != count:
        raise SystemExit(f"[FAIL] {name}: 锚点命中 {n} 次（期望 {count}）")
    src = src.replace(anchor, new, count)
    applied.append(name)


# ---------------------------------------------------------------- 1. DeletePolicy
sub(
    '''class Kind(str, Enum):
    """清理项的执行类型。"""
    FILES = "files"
    WILD_TEMP = "wild_temp"
    COMMAND = "command"
    APP_CACHE = "app_cache"        # 在应用根目录下自动发现缓存子目录
    KEEP_NEWEST = "keep_newest"    # 目录名带版本号,每组只保留最新,其余可清
''',
    '''class Kind(str, Enum):
    """清理项的执行类型。"""
    FILES = "files"
    WILD_TEMP = "wild_temp"
    COMMAND = "command"
    APP_CACHE = "app_cache"        # 在应用根目录下自动发现缓存子目录
    KEEP_NEWEST = "keep_newest"    # 目录名带版本号,每组只保留最新,其余可清


class DeletePolicy(str, Enum):
    """删除策略 —— 决定删下去的东西进回收站还是永久消失。

    审查报告 P0-1:界面写着「删除默认移入回收站,可恢复」,而垃圾清理主链路
    实际是 Path.unlink() 永久删除。把策略提成显式参数后,UI 文案由它派生,
    两端不再可能说两套话。
    """
    RECYCLE = "recycle"   # 走 Windows 回收站,可恢复(默认)
    PURGE = "purge"       # 永久删除,不可恢复


# T1FIX: 默认策略取安全一侧 —— 误删的代价是数据丢失。
DELETE_POLICY_DEFAULT = DeletePolicy.RECYCLE

# 供 UI 文案派生用(ui/components/policy_text.py 会读)。
DELETE_POLICY_HINT = {
    DeletePolicy.RECYCLE: "删除默认移入回收站,可恢复",
    DeletePolicy.PURGE: "删除为永久删除,不可恢复",
}

# 运行期生效的策略。GUI 设置页可读写 → 新建的 Cleaner 自动跟随。
DELETE_POLICY = DELETE_POLICY_DEFAULT


def set_delete_policy(policy) -> str:
    """切换运行期删除策略,返回 'recycle' / 'purge'。非法值直接抛错,不静默退回。"""
    global DELETE_POLICY
    value = getattr(policy, "value", policy)
    if value not in {p.value for p in DeletePolicy}:
        raise ValueError(f"非法删除策略: {policy!r}(只接受 'recycle' / 'purge')")
    DELETE_POLICY = DeletePolicy(value)
    return value


def get_delete_policy() -> DeletePolicy:
    """读取当前运行期删除策略。"""
    return DELETE_POLICY
''',
    "DeletePolicy",
)

# ------------------------------------------------- 2. all_targets_valid + registry
sub(
    '''def all_targets_valid(targets) -> bool:
    """启动时校验:每项 id 唯一、必填字段齐全、kind/level 合法、command 类型有授权命令。"""
    seen = set()
    for t in targets:
        # CleanTarget 实例
        if not isinstance(t, CleanTarget):
            raise TypeError(f"CLEAN_TARGETS 含非 CleanTarget 项: {type(t).__name__}")
        if t.id in seen:
            raise ValueError(f"CLEAN_TARGETS 重复 id: {t.id}")
        seen.add(t.id)
    return True
''',
    '''def all_targets_valid(targets) -> bool:
    """启动时校验:每项 id 唯一、必填字段齐全、kind/level 合法、command 类型有授权命令。

    T1FIX(P0-2):额外检查「展开后路径不得残留 %」。`%ROAMING%` 这类未定义占位符
    会让 `os.path.expandvars` 原样返回,于是保护规则静默失效(fail-open)——
    本该保护的微信聊天记录、WPS 备份会被当缓存删掉。宁可启动就炸,
    也不要用户事后发现数据没了。
    """
    seen = set()
    for t in targets:
        # CleanTarget 实例
        if not isinstance(t, CleanTarget):
            raise TypeError(f"CLEAN_TARGETS 含非 CleanTarget 项: {type(t).__name__}")
        if t.id in seen:
            raise ValueError(f"CLEAN_TARGETS 重复 id: {t.id}")
        seen.add(t.id)
        for attr in ("paths", "roots", "scan_roots"):
            for raw in (t.get(attr) or []):
                expanded = os.path.expandvars(str(raw))
                if "%" in expanded:
                    raise ValueError(
                        f"清理项 {t.id} 的 {attr} 展开后仍含 %: {raw!r} -> {expanded!r}"
                        f"(占位符未定义,该规则会静默失效)"
                    )
    return True


def check_target_registry(targets=None) -> dict:
    """规则健康检查(不抛异常),供启动告警与测试用。

    T1FIX(建议6 / P2-2):返回
      percent_residue  展开后仍含 % 的条目 [(target_id, raw_path)]
      duplicate_paths  被多个 target 引用的同一规范化路径 [(norm, [ids])]
    后者会导致可清理量重复累加,以及「同一目录既是安全档又是谨慎档」的语义矛盾。
    """
    targets = list(CLEAN_TARGETS if targets is None else targets)
    residue = []
    by_path = {}
    for t in targets:
        for attr in ("paths", "roots", "scan_roots"):
            for raw in (t.get(attr) or []):
                expanded = os.path.expandvars(str(raw))
                if "%" in expanded:
                    residue.append((t.id, str(raw)))
                    continue
                norm = os.path.normcase(os.path.normpath(expanded))
                by_path.setdefault(norm, []).append(t.id)
    dupes = []
    for norm, owners in by_path.items():
        uniq = sorted(set(owners))
        if len(uniq) > 1:
            dupes.append((norm, uniq))
    return {"percent_residue": residue, "duplicate_paths": dupes}
''',
    "all_targets_valid+registry",
)

# ------------------------------------------------------------- 3. _expand_spec_paths
sub(
    '''_ALL_SPECS = list(_CLEAN_TARGET_SPECS) + list(_mp.machine_target_specs())
CLEAN_TARGETS = [CleanTarget(**spec) for spec in _ALL_SPECS]
''',
    '''_ALL_SPECS = list(_CLEAN_TARGET_SPECS) + list(_mp.machine_target_specs())


def _expand_spec_paths(specs):
    """建表前把路径统一过一遍档案的 expand()。

    T1FIX:内置项用 `%APPDATA%` 这类真实环境变量,而本机档案里用 `%ROAMING%`
    这类**非标准**占位符。职责划分——档案侧负责把 ROAMING 映射到 APPDATA,
    引擎侧只负责调用,两边不重叠。
    """
    out = []
    for spec in specs:
        s = dict(spec)
        for attr in ("paths", "roots", "scan_roots"):
            if s.get(attr):
                s[attr] = [_mp.expand(p) for p in s[attr]]
        out.append(s)
    return out


CLEAN_TARGETS = [CleanTarget(**spec) for spec in _expand_spec_paths(_ALL_SPECS)]
''',
    "_expand_spec_paths",
)

# ------------------------------------------------- 4. should_clean + delete_path
sub(
    '''def safe_remove_file(path: Path) -> bool:
    """删除单文件。NTFS 上 chmod 几乎无效,直接放弃 chmod 回退以省一次 syscall。"""
    if not path.exists():
        return False
    if path.name in PROTECTED_NAMES:
        return False
    try:
        path.unlink()
        return True
    except (PermissionError, OSError):
        return False
''',
    '''def _policy_value(policy) -> str:
    """把 DeletePolicy / 字符串统一成 'recycle' / 'purge'。"""
    if policy is None:
        policy = DELETE_POLICY
    value = getattr(policy, "value", policy)
    return "recycle" if value == "recycle" else "purge"


def should_clean(path: str, whitelist: dict = None, profile=None) -> bool:
    """**唯一的「这个路径能不能删」判定**,扫描与清理都调用它。

    T1FIX(P2-1):以前 Scanner 只统计体积、完全不过滤白名单/保护名单,Cleaner 才过滤,
    于是「可清理 1.2 GB」→ 实际删 0 个。判定收敛成一个函数后,
    扫描显示的数字就是真正能删掉的东西。
    """
    if not path:
        return False
    p = Path(path)
    if p.name in PROTECTED_NAMES:
        return False
    try:
        if is_whitelisted(str(p), whitelist or {}):
            return False
    except Exception:
        # 白名单解析异常时保守处理:不删
        return False
    if is_protected_path(str(p)):
        return False
    return True


def delete_path(path, *, policy=None, is_dir=None, whitelist: dict = None) -> bool:
    """**唯一的删除入口**:按 DeletePolicy 决定走回收站还是永久删除。

    T1FIX(P0-1):根因是三条删除链路各自为政 —— cleaner 主链路 Path.unlink()
    永久删除,而 UI 上写着「删除默认移入回收站,可恢复」。现在所有调用方都走这里。
    """
    if not path:
        return False
    p = Path(path)
    if not p.exists() and not p.is_symlink():
        return False
    if not should_clean(str(p), whitelist):
        return False
    if is_dir is None:
        try:
            is_dir = p.is_dir() and not p.is_symlink()
        except OSError:
            is_dir = False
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


def safe_remove_file(path: Path, policy=None, whitelist: dict = None) -> bool:
    """删除单文件。**默认走回收站**(policy 取 DELETE_POLICY)。

    NTFS 上 chmod 几乎无效,直接放弃 chmod 回退以省一次 syscall。
    需要永久删除时显式传 policy=DeletePolicy.PURGE。
    """
    return delete_path(path, policy=policy, is_dir=False, whitelist=whitelist)
''',
    "should_clean+delete_path",
)

# --------------------------------------------------------------- 5. 统计不虚高
sub(
    '''def _delete_collected(files: list, dirs_with_depth: list, root: Path,
                      parallel: bool = True, workers: int = 8) -> tuple:
    """把单遍扫描结果(files + dirs_with_depth)实际删除。

    快路径:大目录(>5000 文件)直接 shutil.rmtree(ignore_errors=True),
    C 实现的递归+rmdir 比 Python 循环快 2-3x。
    """
    if not files and not dirs_with_depth:
        try:
            os.rmdir(root)
        except (PermissionError, OSError):
            pass
        return 0, 0

    # 大目录快路径(只在无白名单时调用,_safe_remove_dir_with_whitelist 走慢路径)
    if len(files) > 5000:
        try:
            shutil.rmtree(root, ignore_errors=True)
        except Exception:
            pass
        return len(files), sum(s for _, s in files)
''',
    '''def _dir_size_quiet(path) -> int:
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
''',
    "_delete_collected",
)

# --------------------------------------- 6. safe_remove_dir 根目录 + 统计 + 快路径
sub(
    '''    try:
        os.rmdir(root)
    except (PermissionError, OSError):
        pass
    return r, f
''',
    '''    # T1FIX(P3):不删目标目录本体,只清空内容
    if remove_root:
        try:
            os.rmdir(root)
        except (PermissionError, OSError):
            pass
    return r, f
''',
    "safe_remove_dir_root",
)

sub(
    '''        # shutil.rmtree 不返回 (removed, freed),自己估算
        return len(files), sum(s for _, s in files)
''',
    '''        # T1FIX(P2-3):不返回 (removed, freed),按删除前后真实体积差额报告,
        # 而不是把「计划删的」当成「已经删掉的」。
        after = _dir_size_quiet(path) if path.exists() else 0
        freed = max(0, before_fast - after)
        if before_fast > 0:
            removed = int(round(len(files) * (freed / before_fast)))
        else:
            removed = 0 if path.exists() else len(files)
        return removed, freed
''',
    "safe_remove_dir_fastpath",
)

sub(
    '''    if len(files) > 5000:
        try:
            shutil.rmtree(path, onerror=_collect_onerror)
''',
    '''    if len(files) > 5000:
        before_fast = _dir_size_quiet(path)
        try:
            shutil.rmtree(path, onerror=_collect_onerror)
''',
    "safe_remove_dir_before",
)

# --------------------------------------------------------------- 7. _SKIP_DIRS
sub(
    '''_SKIP_DIRS = frozenset({
    "$Recycle.Bin", "System Volume Information", "$WinREAgent",
    "$RECYCLE.BIN", "Config.Msi", "MSOCache",
})


def _should_skip_dir(name: str) -> bool:
    return name in _SKIP_DIRS or name.startswith(".") and name in (".git", ".svn", ".hg")
''',
    '''_SKIP_DIRS = frozenset({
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
    (junction 不是 symlink)。Windows 的 AppData\\Local\\Application Data 正是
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
''',
    "_SKIP_DIRS",
)

# ---------------------------------- 8. junction 跳过（三处 scandir 循环）
sub(
    '''                            name = entry.name
                            if name in _SKIP_DIRS or name in skip:
                                continue
                            _walk(Path(entry.path), depth + 1)''',
    '''                            name = entry.name
                            if name in _SKIP_DIRS or name in skip:
                                continue
                            # T1FIX(P2-4):junction / 重解析点跳过
                            if _is_reparse_dir(entry):
                                continue
                            _walk(Path(entry.path), depth + 1)''',
    "junction_walk",
)

sub(
    '''                            name = entry.name
                            if name in _SKIP_DIRS or name in skip:
                                continue
                            q.put((Path(entry.path), depth + 1))''',
    '''                            name = entry.name
                            if name in _SKIP_DIRS or name in skip:
                                continue
                            # T1FIX(P2-4):junction / 重解析点跳过
                            if _is_reparse_dir(entry):
                                continue
                            q.put((Path(entry.path), depth + 1))''',
    "junction_parallel",
)

sub(
    '''                        if entry.is_dir(follow_symlinks=False):
                            if entry.name in skip:
                                continue
                            sub = Path(entry.path)''',
    '''                        if entry.is_dir(follow_symlinks=False):
                            if entry.name in skip:
                                continue
                            # T1FIX(P2-4):junction / 重解析点跳过
                            if _is_reparse_dir(entry):
                                continue
                            sub = Path(entry.path)''',
    "junction_scan_for_deletion",
)

# --------------------------------------------------- 9. SHFILEOPSTRUCTW 字段类型
sub(
    '''        ("fAnyOperationsAborted", ctypes.c_bool),''',
    '''        # T1FIX(P3):Win32 里是 BOOL(4 字节),声明成 c_bool(1 字节)会让
        # 「用户中止」标志读到错位字节,永远识别不到。
        ("fAnyOperationsAborted", ctypes.c_int),''',
    "shfileop_field",
)

# ------------------------------------------- 10. 批量回收站：真实成功集合
sub(
    '''        # 部分失败:Windows 用 fAnyOperationsAborted 表示,但具体哪个失败无法获取。
        # 保守策略:把全部 valid 视为失败,留给调用方重试或人工介入。
        _logger.warning("SHFileOperationW 批量部分失败 rc=%s aborted=%s count=%d",
                        result, op.fAnyOperationsAborted, len(valid))
        return 0, list(valid) + list(invalid)
    except Exception as e:
        _logger.warning("SHFileOperationW 批量异常: %s", e)
        return 0, list(valid) + list(invalid)
''',
    '''        # T1FIX(P2-11):Windows 不告诉我们具体哪个失败。以前保守地把全部 valid
        # 都算失败,于是「删了 99 个、1 个被占用」显示成「0 成功、N 失败」,
        # 用户重复操作还以为工具坏了。现在逐条复核路径是否仍存在。
        _logger.warning("SHFileOperationW 批量部分失败 rc=%s aborted=%s count=%d",
                        result, op.fAnyOperationsAborted, len(valid))
        survivors = [p for p in valid if os.path.exists(p)]
        return len(valid) - len(survivors), survivors + list(invalid)
    except Exception as e:
        _logger.warning("SHFileOperationW 批量异常: %s", e)
        survivors = [p for p in valid if os.path.exists(p)]
        return len(valid) - len(survivors), survivors + list(invalid)
''',
    "recycle_batch",
)

# --------------------------------------------------------------- 11. Cleaner 类
sub(
    '''class Cleaner:
    def __init__(self, log_callback=None, progress_callback=None, whitelist=None,
                 drive: str = None):
        self.log = log_callback or print
        self.progress = progress_callback or (lambda *a, **kw: None)
        self._cancel = threading.Event()
        self._pause = threading.Event()
        self._pause.set()
        self.whitelist = whitelist  # dict 或 None
        # 目标磁盘:与 Scanner 保持一致,保证「扫描看到的」和「删掉的」是同一批路径
        self.drive = normalize_drive(drive) if drive else None

    def cancel(self):
        self._cancel.set()
        self._pause.set()
''',
    '''class Cleaner:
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
        """单路径删除,按 self.policy 分派。返回 (removed, freed, ok)。"""
        if _policy_value(self.policy) == "recycle":
            try:
                size = ep.stat().st_size if ep.is_file() else _dir_size_quiet(ep)
            except (PermissionError, OSError):
                size = 0
            ok = move_to_recycle_bin(str(ep))
            return (1 if ok else 0), (size if ok else 0), ok
        if ep.is_file():
            try:
                size = ep.stat().st_size
            except (PermissionError, OSError):
                size = 0
            ok = safe_remove_file(ep, policy=DeletePolicy.PURGE)
            return (1 if ok else 0), (size if ok else 0), ok
        if self.whitelist:
            removed, freed, _skipped = self._safe_remove_dir_with_whitelist(ep)
        else:
            removed, freed = safe_remove_dir(ep, onerror=self._collect_remove_error)
        return removed, freed, (removed > 0 or not ep.exists())
''',
    "Cleaner_init",
)

# --------------------------------- 12. _safe_remove_dir_with_whitelist 真实统计
sub(
    '''        # 第一遍:过滤白名单(单线程,is_whitelisted 不重)
        to_del = []
        for fp, size, _ in files:
            if is_whitelisted(fp, wl):
                skipped += 1
            else:
                to_del.append((Path(fp), size))
        # 第二遍:并发删除
        r, f = _remove_files_concurrent(to_del, workers=8)
        removed += r
        freed += f
''',
    '''        # 第一遍:过滤(白名单 + 保护名单,与 should_clean 同一判定)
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
''',
    "whitelist_dir_stats",
)

sub(
    '''            else:
                with ThreadPoolExecutor(max_workers=8) as ex:
                    list(ex.map(_rm, all_dirs,
                                chunksize=max(1, len(all_dirs) // 32)))
        try:
            os.rmdir(path)
        except (PermissionError, OSError):
            pass
        return removed, freed, skipped
''',
    '''            else:
                with ThreadPoolExecutor(max_workers=8) as ex:
                    list(ex.map(_rm, all_dirs,
                                chunksize=max(1, len(all_dirs) // 32)))
        # T1FIX(P3):不删目标目录本体(Recent / Office 这类目录需要存在)
        return removed, freed, skipped
''',
    "whitelist_dir_root",
)

# --------------------------------------------------- 13. clean_paths / clean_files
sub(
    '''            # 目标级保护:整项跳过(而不是只做文件级过滤)
            if is_protected_path(str(ep)):
                result["skipped"] += 1
                self.log(f"  跳过(受保护): {ep}")
                continue
            try:
                if ep.is_file():
                    size = ep.stat().st_size
                    if safe_remove_file(ep):
                        result["removed"] += 1
                        result["freed"] += size
                    else:
                        result["errors"] += 1
                else:
                    if self.whitelist:
                        removed, freed, skipped = self._safe_remove_dir_with_whitelist(ep)
                    else:
                        removed, freed = safe_remove_dir(ep, onerror=self._collect_remove_error)
                        skipped = 0
                    result["removed"] += removed
                    result["freed"] += freed
                    result["skipped"] += skipped
                    if getattr(self, "_last_remove_errors", 0):
                        result["errors"] += self._last_remove_errors
                        self._last_remove_errors = 0
''',
    '''            # T1FIX(P2-1):统一判定 —— 白名单 + 保护名单
            if not should_clean(str(ep), self.whitelist):
                result["skipped"] += 1
                self.log(f"  跳过(受保护/白名单): {ep}")
                continue
            try:
                removed, freed, ok = self._delete_one(ep)
                result["removed"] += removed
                result["freed"] += freed
                if not ok and ep.exists():
                    result["errors"] += 1
                if getattr(self, "_last_remove_errors", 0):
                    result["errors"] += self._last_remove_errors
                    self._last_remove_errors = 0
''',
    "clean_paths",
)

sub(
    '''        expanded = []
        for p in target["paths"]:
            expanded.extend(expand_glob(p, self.drive))
        for p in expanded:
            ep = expand_path(p, self.drive)
            if not ep.exists():
                continue
            # 目标级保护:整项跳过。
            # 精确豁免(DELETE_ALLOWLIST)优先,保证受保护目录下的已核对垃圾仍能删。
            if is_protected_path(str(ep)):
                result["skipped"] += 1
                self.log(f"  跳过(受保护): {ep}")
                continue
            # 单文件白名单检查
            if ep.is_file() and is_whitelisted(str(ep), self.whitelist or {}):
                result["skipped"] += 1
                continue
            try:
                if ep.is_file():
                    size = ep.stat().st_size
                    if safe_remove_file(ep):
                        result["removed"] += 1
                        result["freed"] += size
                    else:
                        result["errors"] += 1
                else:
                    # 目录:有白名单走细粒度删除,无白名单走快路径
                    if self.whitelist:
                        removed, freed, skipped = self._safe_remove_dir_with_whitelist(ep)
                    else:
                        removed, freed = safe_remove_dir(ep, onerror=self._collect_remove_error)
                        skipped = 0
                    result["removed"] += removed
                    result["freed"] += freed
                    result["skipped"] += skipped
                    # P0 安全:onerror 收集到的失败 = errors
                    if getattr(self, "_last_remove_errors", 0):
                        result["errors"] += self._last_remove_errors
                        self._last_remove_errors = 0
''',
    '''        expanded = []
        for p in target["paths"]:
            expanded.extend(expand_glob(p, self.drive))
        # T1FIX(P3):%TEMP% 与 %LOCALAPPDATA%\\Temp 常指向同一目录,同一 target 内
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
            # T1FIX(P2-1):统一判定(精确豁免仍优先于目录保护)
            if not should_clean(str(ep), self.whitelist):
                result["skipped"] += 1
                self.log(f"  跳过(受保护/白名单): {ep}")
                continue
            try:
                removed, freed, ok = self._delete_one(ep)
                result["removed"] += removed
                result["freed"] += freed
                if not ok and ep.exists():
                    result["errors"] += 1
                # P0 安全:onerror 收集到的失败 = errors
                if getattr(self, "_last_remove_errors", 0):
                    result["errors"] += self._last_remove_errors
                    self._last_remove_errors = 0
''',
    "clean_files",
)

sub(
    '''        wl = self.whitelist or {}
        file_specs = []
        skipped = 0
        for p in scan.get("paths", []):
            if wl and is_whitelisted(p, wl):
                skipped += 1
                continue
            fp = Path(p)
            try:
                size = fp.stat().st_size if fp.exists() else 0
            except (PermissionError, OSError):
                continue
            file_specs.append((fp, size))
        r, f = _remove_files_concurrent(file_specs, workers=8)
        result["removed"] += r
        result["freed"] += f
        result["skipped"] += skipped
        result["errors"] += len(file_specs) - r
        return result
''',
    '''        file_specs = []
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
''',
    "clean_wild_temp",
)

# ------------------------------------------------------------ 14. 回收站死锁
sub(
    '''                self.parent.after(
                    0,
                    lambda: self._confirm_and_empty_recycle(rb_size),
                )
                # 同步等待 _confirm_and_empty_recycle 在主线程做完
                # (after callback 已经在主线程弹窗)
                # 这里通过 Event 同步回收站操作结果
                self._rb_event = threading.Event()
                self._rb_event.wait()
                if getattr(self, "_rb_success", False):
                    self.log("  -> 回收站已清空", "ok")
                else:
                    self.log("  -> 回收站清空失败或用户取消", "warn")
''',
    '''                # T1FIX(P0-3):以前是「先 after(0) 再建 Event」,主线程若在
                # 后台线程跑到下一行之前就执行完回调,final getattr 拿到 None,
                # 后台线程的无超时 wait() 永远醒不来 → 界面 busy 卡死、
                # 按钮全灰、只能杀进程。现在先建 Event 与结果位,再投递回调,
                # 并给 wait 加超时兜底。
                self._rb_event = threading.Event()
                self._rb_success = False
                self.parent.after(
                    0,
                    lambda: self._confirm_and_empty_recycle(rb_size),
                )
                if self._rb_event.wait(timeout=180):
                    if self._rb_success:
                        self.log("  -> 回收站已清空", "ok")
                    else:
                        self.log("  -> 回收站清空失败或用户取消", "warn")
                else:
                    self.log(
                        "  -> 等待回收站确认超时,本次跳过清空(清理结果不受影响)",
                        "warn",
                    )
''',
    "rb_deadlock",
)

# ------------------------------------------------------ 15. 重复文件整组保护
sub(
    '''        if not to_delete:
            messagebox.showwarning("提示", "请先勾选要删除的文件")
            return
        if not messagebox.askyesno(''',
    '''        if not to_delete:
            messagebox.showwarning("提示", "请先勾选要删除的文件")
            return
        # T1FIX(P2-9):按组校验「全组被选中」——同组全部勾上等于把这批内容彻底
        # 删掉,光靠一句「建议每组保留 1 个」拦不住,必须强提示且默认取消。
        sel = set(to_delete)
        fully_selected = []
        for group in self.duplicates:
            paths = [f["path"] for f in group]
            if paths and all(pp in sel for pp in paths):
                fully_selected.append(paths)
        if fully_selected:
            sample = "\\n".join(f"  · {pp}" for pp in fully_selected[0][:3])
            more = f"\\n  ...等 {len(fully_selected)} 组" if len(fully_selected) > 1 else ""
            if not messagebox.askyesno(
                "警告:整组内容会被删光",
                f"有 {len(fully_selected)} 组重复文件的**所有副本**都被勾选了。\\n"
                f"删除后这组内容将不再存在于任何位置(回收站仍可恢复,但需手动找回)。\\n\\n"
                f"例如:\\n{sample}{more}\\n\\n"
                f"确定要继续吗?建议每组至少保留 1 份。",
                icon="warning",
                default="no",
            ):
                return
        if not messagebox.askyesno(''',
    "duplicate_group_guard",
)

# ------------------------------------------------------------- 16. CLI 会话准备
sub(
    '''def _headless_targets(ids_arg: str, level_arg: str) -> list:''',
    '''def prepare_session(targets, *, whitelist=None, allow_advanced: bool = False,
                    admin: bool = None, drive: str = None, policy=None) -> dict:
    """**一次性清理会话的准备逻辑** —— GUI 与 CLI 共用,消除两端行为差(P1-1)。

    T1FIX:以前 GUI 每次清理都加载白名单、高级项要逐项确认 + 强制还原点;
    而 `--cli` 与 `--clean --yes` 完全绕过白名单,把 dism /resetbase、
    vssadmin delete shadows、powercfg /h off 一起执行 —— 不可逆且无还原点。

    返回 {targets, whitelist, policy, admin, drive, notes}。
    """
    notes = []
    wl = whitelist
    if wl is None:
        wl = load_whitelist()
    try:
        wl = {
            "extensions": list(wl.get("extensions", [])),
            "path_prefixes": sanitize_path_prefixes(wl.get("path_prefixes", [])),
        }
    except Exception:
        wl = {"extensions": [], "path_prefixes": []}

    use_admin = is_admin() if admin is None else bool(admin)
    picked = list(targets)

    target_drive = normalize_drive(drive) if drive else _SYSTEM_DRIVE
    if target_drive != _SYSTEM_DRIVE:
        system_only = [t for t in picked if _target_is_system_only(t)]
        if system_only:
            picked = [t for t in picked if not _target_is_system_only(t)]
            notes.append(
                f"目标为 {target_drive} 盘,已跳过 {len(system_only)} 个系统级操作"
                f"(仅对系统盘生效): {', '.join(t['id'] for t in system_only)}"
            )

    advanced = [t for t in picked if t["level"] == Level.ADVANCED]
    if advanced:
        if not use_admin:
            picked = [t for t in picked if t["level"] != Level.ADVANCED]
            notes.append(
                f"当前非管理员,已跳过 {len(advanced)} 个高级项: "
                f"{', '.join(t['id'] for t in advanced)}"
                f"(用管理员身份运行可执行系统级清理)"
            )
        elif not allow_advanced:
            picked = [t for t in picked if t["level"] != Level.ADVANCED]
            notes.append(
                f"高级项不可逆(组件存储 ResetBase / 关闭休眠 / 删卷影副本),"
                f"默认不执行。已跳过 {len(advanced)} 个: "
                f"{', '.join(t['id'] for t in advanced)};"
                f"确需执行请显式加 --allow-advanced"
            )

    return {
        "targets": picked,
        "whitelist": wl,
        "policy": policy if policy is not None else DELETE_POLICY,
        "admin": use_admin,
        "drive": target_drive,
        "notes": notes,
    }


def _headless_targets(ids_arg: str, level_arg: str) -> list:''',
    "prepare_session",
)

sub(
    '''    if choice == "1":
        sc = Scanner(log_callback=lambda *a, **kw: print(*a))
        sc.scan_all()
        confirm = _safe_input("\\n确认清理? (y/N) > ", "n").strip().lower()
        if confirm == "y":
            Cleaner(log_callback=lambda *a, **kw: print(*a)).clean_all(
                [t["id"] for t in CLEAN_TARGETS]
            )
''',
    '''    if choice == "1":
        # T1FIX(P1-1):CLI 也加载白名单,且默认不执行 advanced 项。
        # 以前这里一句 y/N 就把 106 个 target 全清了。
        session = prepare_session(
            CLEAN_TARGETS, whitelist=load_whitelist(), allow_advanced=False,
        )
        for note in session["notes"]:
            print(f"ℹ {note}")
        ids = [t["id"] for t in session["targets"]]
        sc = Scanner(log_callback=lambda *a, **kw: print(*a))
        sc.scan_all(ids)
        confirm = _safe_input("\\n确认清理? (y/N) > ", "n").strip().lower()
        if confirm == "y":
            Cleaner(log_callback=lambda *a, **kw: print(*a),
                    whitelist=session["whitelist"],
                    policy=session["policy"]).clean_all(ids)
''',
    "run_cli",
)

# --------------------------------------------------------- 17. headless 参数
sub(
    '''    if not want_scan:
        _print_profile(False)
        print("\\n用法: cleaner.py [--profile] [--scan] [--clean] "
              "[--level safe|local|caution|advanced|all] [--ids a,b] "
              "[--drive D] [--json] [--yes]")
        return 0
''',
    '''    if not want_scan:
        _print_profile(False)
        print("\\n用法: cleaner.py [--profile] [--scan] [--clean] [--dry-run] "
              "[--level safe|local|caution|advanced|all] [--ids a,b] "
              "[--drive D] [--json] [--yes] [--allow-advanced] "
              "[--recycle|--purge]")
        print("  高级项(组件存储/休眠/卷影)默认不执行,需显式 --allow-advanced")
        print("  删除策略默认进回收站(--recycle),--purge 为永久删除")
        return 0

    # T1FIX(P1-1):--dry-run 只预览,不写任何文件、不执行任何系统命令
    dry_run = "--dry-run" in argv
''',
    "headless_usage",
)

sub(
    '''    if drive and drive != _SYSTEM_DRIVE:
        system_only = [t["id"] for t in targets if _target_is_system_only(t)]
        if system_only:
            targets = [t for t in targets if not _target_is_system_only(t)]
            if not as_json:
                print(f"⚠ 目标为 {drive} 盘,已跳过 {len(system_only)} 个"
                      f"系统级操作(仅对系统盘生效): {', '.join(system_only)}")

    # 非管理员时跳过需要提权的 advanced 项,并明确告知
    admin = is_admin()
    skipped_admin = []
    if not admin:
        need_admin = [t for t in targets if t["level"] == Level.ADVANCED]
        if need_admin:
            skipped_admin = [t["id"] for t in need_admin]
            targets = [t for t in targets if t["level"] != Level.ADVANCED]
            if not as_json:
                print(f"⚠ 当前非管理员,已跳过 {len(skipped_admin)} 个高级项: "
                      f"{', '.join(skipped_admin)}")
                print("  (用管理员身份运行可执行系统级清理)")
''',
    '''    # T1FIX(P1-1):系统级命令项/高级项/白名单统一由 prepare_session 判定,
    # 与 GUI 走同一套逻辑。
    use_policy = (DeletePolicy.PURGE if "--purge" in argv
                  else DeletePolicy.RECYCLE)
    all_requested = list(targets)
    session = prepare_session(
        targets,
        whitelist=load_whitelist(),      # CLI 不再绕过用户白名单
        allow_advanced="--allow-advanced" in argv,
        admin=is_admin(),
        drive=drive,
        policy=use_policy,
    )
    targets = session["targets"]
    kept_ids = {t["id"] for t in targets}
    skipped_admin = [t["id"] for t in all_requested if t["id"] not in kept_ids]
    if not as_json:
        for note in session["notes"]:
            print(f"⚠ {note}")
''',
    "headless_session",
)

sub(
    '''    before = get_disk_usage(target_drive)["free"]
    cl = Cleaner(log_callback=_log, drive=drive)
    stats = cl.clean_all([t["id"] for t in targets])
''',
    '''    if dry_run:
        # T1FIX(P1-1):只报告,不动任何文件
        print("\\n[dry-run] 以下动作**未执行**,仅预览:")
        for t in targets:
            r = sc.results.get(t["id"], {})
            if r.get("size", 0) <= 0:
                continue
            way = "永久删除" if use_policy == DeletePolicy.PURGE else "移入回收站"
            print(f"  · {t['name']} [{t['level'].value}] "
                  f"{human_size(r['size'])} / {r.get('files', 0)} 个文件 → {way}")
        print(f"[dry-run] 删除策略: {use_policy.value}")
        return 0

    if "--yes" not in argv:
        ans = _safe_input("\\n确认清理? (y/N) > ", "n").strip().lower()
        if ans != "y":
            print("已取消")
            return 0

    before = get_disk_usage(target_drive)["free"]
    cl = Cleaner(log_callback=_log, drive=drive,
                 whitelist=session["whitelist"], policy=use_policy)
    stats = cl.clean_all([t["id"] for t in targets])
''',
    "headless_dryrun",
)

# 删除原来的确认段（已被上面合并）
src = src.replace('''    if not want_clean:
        return 0

    if "--yes" not in argv:
        ans = _safe_input("\\n确认清理? (y/N) > ", "n").strip().lower()
        if ans != "y":
            print("已取消")
            return 0

    before = get_disk_usage''', '''    if not want_clean:
        return 0

    before = get_disk_usage''', 1)

# ------------------------------------------------------------- 18. 线程安全
sub(
    '''    def _log(self, msg: str, level: str = "info"):
        if not hasattr(self, "log_text"):
            return
        # 级别过滤
        lv = self.log_levels.get(level) if hasattr(self, "log_levels") else None
        if lv is not None and not lv.get():
            return
        self.log_text.config(state=tk.NORMAL)
        ts = datetime.now().strftime("%H:%M:%S")
        prefix = {"info": "  ", "ok": "✓ ", "warn": "! ", "err": "✗ "}.get(level, "  ")
        self.log_text.insert(tk.END, f"[{ts}] {prefix}{msg}\\n")
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _clear_log(self):
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _set_status(self, msg: str, percent: float = None):
        self.status_lbl.config(text=msg)
''',
    '''    # T1FIX(P2-6):worker 线程会直接调 _log / _set_status(log_callback 就在
    # 扫描/清理线程里跑),而 Tk 只保证主线程安全。以前直接 Text.insert /
    # Label.config,在 Python 3.13 上可能抛 "main thread is not in main loop"
    # 或渲染错乱。这里统一转投主线程;已在主线程时同步执行以保持原有时序。
    def _run_on_main(self, fn):
        try:
            in_main = threading.current_thread() is threading.main_thread()
        except Exception:
            in_main = True
        if in_main:
            try:
                return fn()
            except Exception:
                return None
        try:
            return self.root.after(0, fn)
        except Exception:
            try:
                return fn()
            except Exception:
                return None

    def _log(self, msg: str, level: str = "info"):
        self._run_on_main(lambda: self._log_impl(msg, level))

    def _log_impl(self, msg: str, level: str = "info"):
        if not hasattr(self, "log_text"):
            return
        # 级别过滤
        lv = self.log_levels.get(level) if hasattr(self, "log_levels") else None
        if lv is not None and not lv.get():
            return
        self.log_text.config(state=tk.NORMAL)
        ts = datetime.now().strftime("%H:%M:%S")
        prefix = {"info": "  ", "ok": "✓ ", "warn": "! ", "err": "✗ "}.get(level, "  ")
        self.log_text.insert(tk.END, f"[{ts}] {prefix}{msg}\\n")
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _clear_log(self):
        self._run_on_main(self._clear_log_impl)

    def _clear_log_impl(self):
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _set_status(self, msg: str, percent: float = None):
        self._run_on_main(lambda: self._set_status_impl(msg, percent))

    def _set_status_impl(self, msg: str, percent: float = None):
        self.status_lbl.config(text=msg)
''',
    "thread_safety",
)

# --------------------------------------------------------------------- 19. gc
sub('''import re
import gc
import hashlib''', '''import re
import hashlib''', "remove_gc")

# ------------------------------------------------------------------ 符号校验
# 幂等检查曾漏判 DeletePolicy 段（首行注释恰好已存在于别处），
# 导致脚本「成功」但类没写进去。这里做一次硬校验：所有必须符号都要在。
REQUIRED_SYMBOLS = {
    "class DeletePolicy(str, Enum):": "DeletePolicy 枚举",
    "DELETE_POLICY_DEFAULT = DeletePolicy.RECYCLE": "DELETE_POLICY_DEFAULT",
    "DELETE_POLICY_HINT = {": "DELETE_POLICY_HINT",
    "DELETE_POLICY = DELETE_POLICY_DEFAULT": "DELETE_POLICY 运行期变量",
    "def set_delete_policy(policy) -> str:": "set_delete_policy",
    "def get_delete_policy() -> DeletePolicy:": "get_delete_policy",
    "def should_clean(path: str, whitelist: dict = None": "should_clean",
    "def delete_path(path, *, policy=None": "delete_path",
    "def prepare_session(targets, *,": "prepare_session",
    "def check_target_registry(targets=None)": "check_target_registry",
    "def _is_reparse_dir(entry) -> bool:": "_is_reparse_dir",
    "def _dir_size_quiet(path) -> int:": "_dir_size_quiet",
    "def _run_on_main(self, fn):": "_run_on_main",
}
missing = [desc for sym, desc in REQUIRED_SYMBOLS.items() if sym not in src]
if missing:
    raise SystemExit("[FAIL] 缺少必须符号: " + ", ".join(missing))

# ------------------------------------------------------------------ 写盘
if src == orig:
    print("无改动（可能已全部应用）")
else:
    backup = P.with_suffix(".py.bak_t1")
    backup.write_text(orig, encoding="utf-8")
    P.write_text(src, encoding="utf-8")
    print(f"已写入。改动 {len(applied)} 处，跳过 {len(skipped)} 处；备份 {backup.name}")
    for a in applied:
        print("  +", a)
    for s in skipped:
        print("  =", s)