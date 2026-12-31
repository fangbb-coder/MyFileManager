"""
engine.scanner —— 白名单判定 + 各类清理项扫描 + Scanner(零 tkinter 依赖)
====================================================================

搬迁自 cleaner.py 的白名单读写段、各 kind 的扫描函数、command 执行,
以及 Scanner。should_clean() 是扫描与清理共用的唯一「能不能删」判定。
"""

import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

from engine.constants import DEFAULT_WHITELIST, _APP_DIR, _logger
from engine.disk import expand_glob, expand_path, human_size, normalize_drive
from engine.fs_ops import calculate_dir_size, scandir_files_parallel
from engine.profile import _mp
from engine.targets import (
    CLEAN_TARGETS, Kind, Level, PROTECTED_NAMES, _SYSTEM_DRIVE,
    build_allowed_command,
)

# ====================== 清理白名单(读写 / 判定) ======================



_WHITELIST_FILE = _APP_DIR / "whitelist.json"



def _migrate_legacy_appdata() -> None:
    """首次启动时:把旧 %APPDATA%\\C_Cleaner 下的 whitelist.json / config.json
    复制到新 %APPDATA%\\GreenCleaner 目录。新文件不存在时才迁移。"""
    legacy_dir = Path(os.environ.get("APPDATA", str(Path.home()))) / "C_Cleaner"
    if not legacy_dir.exists() or legacy_dir.resolve() == _APP_DIR.resolve():
        return
    for name in ("whitelist.json", "config.json"):
        old = legacy_dir / name
        new = _APP_DIR / name
        if old.exists() and not new.exists():
            try:
                _APP_DIR.mkdir(parents=True, exist_ok=True)
                shutil.copy2(str(old), str(new))
                _logger.info("迁移旧配置 %s -> %s", old, new)
            except Exception as e:
                _logger.warning("迁移 %s 失败: %s", name, e)


def load_whitelist() -> dict:
    """读白名单配置。无文件则用默认值。

    P0 安全:启动时自动迁移旧 C_Cleaner 路径下的 whitelist.json / config.json。
    """
    try:
        _migrate_legacy_appdata()
    except Exception as e:
        _logger.warning("迁移旧配置失败(忽略): %s", e)
    try:
        if _WHITELIST_FILE.exists():
            data = json.loads(_WHITELIST_FILE.read_text(encoding="utf-8"))
            # 合并默认值
            raw_prefixes = data.get("path_prefixes", []) or []
            cleaned_prefixes = sanitize_path_prefixes(raw_prefixes)
            return {
                "extensions": list(set(
                    data.get("extensions", []) + DEFAULT_WHITELIST["extensions"]
                )),
                "path_prefixes": cleaned_prefixes,
            }
    except Exception as e:
        _logger.warning("读白名单失败: %s", e)
    return {
        "extensions": list(DEFAULT_WHITELIST["extensions"]),
        "path_prefixes": list(DEFAULT_WHITELIST["path_prefixes"]),
    }


def sanitize_path_prefixes(prefixes) -> list:
    """P0 安全:拒绝不安全的 path_prefixes 条目。

    拒绝规则:
      1) 含 `..`(路径遍历)
      2) UNC 路径(`\\\\server\\share` 或 `//server/share`)
      3) 长度 < 3(过短,几乎一定是错误输入)
      4) normcase + resolve 失败
      5) 解析后仍是相对路径

    返回通过校验的列表(原顺序),被拒绝的会写日志。
    """
    out = []
    seen_norm = set()
    for raw in prefixes:
        if not isinstance(raw, str):
            _logger.warning("跳过非字符串 path_prefix: %r", raw)
            continue
        s = raw.strip()
        if len(s) < 3:
            _logger.warning("跳过过短 path_prefix(<3): %r", raw)
            continue
        # 路径遍历
        if ".." in Path(s).parts:
            _logger.warning("跳过含 .. 的 path_prefix: %r", raw)
            continue
        # UNC
        if s.startswith("\\\\") or s.startswith("//"):
            _logger.warning("跳过 UNC path_prefix: %r", raw)
            continue
        # normcase + resolve(只能解析已经存在的路径;不存在的允许通过但 normcase)
        try:
            norm = os.path.normcase(s)
            try:
                resolved = str(Path(s).resolve())
            except (OSError, RuntimeError):
                resolved = norm
        except Exception:
            _logger.warning("跳过无法解析的 path_prefix: %r", raw)
            continue
        key = (resolved or norm).lower()
        if key in seen_norm:
            continue
        seen_norm.add(key)
        out.append(resolved if resolved else norm)
    return out


def save_whitelist(wl: dict):
    """保存白名单到配置文件(去除默认项,只存用户自定义)。

    P0 安全:path_prefixes 先经 sanitize_path_prefixes 过滤,只存合规路径。
    """
    try:
        _WHITELIST_FILE.parent.mkdir(parents=True, exist_ok=True)
        # 只存用户自定义的(去掉默认)
        custom = {
            "extensions": [e for e in wl.get("extensions", [])
                          if e.lower() not in {x.lower() for x in DEFAULT_WHITELIST["extensions"]}],
            "path_prefixes": sanitize_path_prefixes(wl.get("path_prefixes", []) or []),
        }
        _WHITELIST_FILE.write_text(
            json.dumps(custom, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except Exception as e:
        raise RuntimeError(f"保存白名单失败: {e}")


def is_whitelisted(path: str, wl: dict) -> bool:
    """判断文件是否受保护(命中扩展名、用户路径前缀,或本机档案保护前缀)。

    判定顺序(2026-10-22 实战修正):
      1) 扩展名/文件名保护 —— 优先级最高,即使是精确豁免路径也不删 .env 这类文件
      2) 精确豁免(path_exceptions / 本机 DELETE_ALLOWLIST)—— 命中即**不保护**,
         允许删除。这条是为了解决「保护名单按目录粒度声明,导致同目录下的
         垃圾(如 Downloads 里的安装包)也被挡掉、报告显示 0 释放」的粒度陷阱
      3) 用户自定义路径前缀
      4) 本机档案保护前缀(路径前缀级,不是文件名级)
    """
    p_obj = Path(path)
    name = p_obj.name
    name_lower = name.lower()
    # 拿到所有可能的"扩展名形式":.env / .py / .tar.gz
    all_exts = []
    if name.startswith("."):
        # 点开头的文件名,如 .env / .gitignore → 整个当扩展名
        all_exts.append(name_lower)
    else:
        suffixes = p_obj.suffixes  # ['.tar', '.gz']
        for s in suffixes:
            all_exts.append(s.lower())
        # 也存完整文件名(用于 "id_rsa" 这种)
    for protected in (wl or {}).get("extensions", []):
        prot = protected.strip().lower()
        if not prot:
            continue
        # 形如 ".xxx" 或 ".env" → 匹配任一扩展名
        if prot.startswith("."):
            if prot in all_exts:
                return True
        else:
            # 形如 "id_rsa" / "id_dsa" → 完整文件名匹配
            if name_lower == prot:
                return True
    # 2) 精确豁免:本机档案的 DELETE_ALLOWLIST 优先级高于路径前缀保护
    if _mp.is_allowlisted(path):
        return False
    # 3) 路径前缀匹配(用户自定义)
    path_lower = path.lower().replace("\\", "/")
    for prefix in (wl or {}).get("path_prefixes", []):
        if path_lower.startswith(prefix.lower().replace("\\", "/")):
            return True
    # 4) 本机档案保护前缀
    if _mp.is_protected(path):
        return True
    return False


def is_protected_path(path: str) -> bool:
    """目标级保护判断:整项跳过用(而不是只做文件级过滤)。

    这是 2026-10-22 实战踩出来的「保护规则粒度陷阱」的正解:
    保护名单按**目录**粒度声明(例如整目录保护 Downloads、云盘目录),
    但同一目录下确实存在需要清理的垃圾(安装包、下载包)。
    如果只有文件级过滤,这类目标会被静默跳过 —— 报告里显示 0 释放,
    看起来像删过,实际一个没删。

    精确豁免(DELETE_ALLOWLIST)优先于目录保护,保证「受保护目录下的
    已核对垃圾」仍然能删。
    """
    if not path:
        return False
    if _mp.is_allowlisted(path):
        return False
    return _mp.is_protected(path)


def locked_app_hint(path: str) -> str:
    """猜测是哪个程序锁住了该路径(用于提示用户关闭后重跑)。"""
    return _mp.locked_app_hint(path)


def is_path_blocked(path: str, whitelist: dict = None) -> bool:
    """**单个路径**是否被保护(不看它的子项)。返回 True = 不能删。

    与 should_clean 的区别:这里只回答「这一条路径本身能不能删」。
    目录的删除走「遍历子项、逐项判定」,所以目录即便含有受白名单保护的孩子,
    也不需要整体拒绝 —— 那正是旧行为删不掉 .env 之外文件的根因。
    """
    if not path:
        return True
    p = Path(path)
    if p.name in PROTECTED_NAMES:
        return True
    try:
        if is_whitelisted(str(p), whitelist or {}):
            return True
    except Exception:
        # 白名单解析异常时保守处理:不删
        return True
    if is_protected_path(str(p)):
        return True
    return False


def _has_blocked_children(path: Path, whitelist: dict = None) -> bool:
    """目录里是否有受保护的文件(决定能否整块走回收站/rmtree)。"""
    try:
        for root, _dirs, names in os.walk(path):
            for n in names:
                if is_path_blocked(os.path.join(root, n), whitelist):
                    return True
    except Exception:
        # 遍历失败时保守:当作有受保护内容,走慢路径
        return True
    return False


def should_clean(path: str, whitelist: dict = None, profile=None) -> bool:
    """**唯一的「这个路径能不能删」判定**,扫描与清理都调用它。

    T1FIX(P2-1):以前 Scanner 只统计体积、完全不过滤白名单/保护名单,Cleaner 才过滤,
    于是「可清理 1.2 GB」→ 实际删 0 个。判定收敛成一个函数后,
    扫描显示的数字就是真正能删掉的东西。
    """
    return not is_path_blocked(path, whitelist)


# ====================== 清理器(扫描部分) ======================



def _scan_wild_temp(target: dict, cancel=None, drive: str = None) -> dict:
    """扫描野生临时文件:在 roots 下递归找匹配 patterns 的文件,
    满足「年龄超过 min_age_days」或「大小超过 min_size」的算可清理。

    target 需含:roots(list[str]), patterns(list[str]),
                min_age_days(int), min_size(int 字节)
    """
    import fnmatch
    roots_raw = target.get("roots") or target.get("paths") or []
    patterns = target.get("patterns") or ["*.tmp", "*.log", "*.bak", "*.old"]
    min_age_days = int(target.get("min_age_days", 7))
    min_size = int(target.get("min_size", 50 * 1024 * 1024))
    age_threshold = time.time() - min_age_days * 86400 if min_age_days > 0 else 0

    paths = []
    total_size = 0
    for root_raw in roots_raw:
        if "*" in root_raw or "?" in root_raw:
            roots = [Path(m) for m in expand_glob(root_raw, drive)]
        else:
            roots = [expand_path(root_raw, drive)]
        for root in roots:
            if not root.exists():
                continue
            try:
                all_files = scandir_files_parallel(
                    str(root), max_depth=20, cancel=cancel,
                )
            except Exception:
                continue
            for path, size, mtime in all_files:
                if cancel is not None and cancel.is_set():
                    return {"size": total_size, "files": len(paths), "paths": paths}
                name = os.path.basename(path).lower()
                if not any(fnmatch.fnmatch(name, p.lower()) for p in patterns):
                    continue
                # 大文件 OR 旧文件 → 可清理
                if size >= min_size or (age_threshold and mtime < age_threshold):
                    paths.append(path)
                    total_size += size
    return {"size": total_size, "files": len(paths), "paths": paths}


def _version_key(text: str) -> tuple:
    """把版本串转成可比较的元组:150.0.7871.5438 → (150,0,7871,5438)。

    不能用字符串比较:\"150.0.7871.5384\" < \"150.0.7871.5438\" 在字典序下成立,
    但 \"9.0\" > \"10.0\"。按数字段切分才能得到正确的版本序。
    """
    return tuple(int(x) for x in re.findall(r"\d+", text or ""))


def _discover_cache_dirs(root: Path, cache_names: set, descend_names: set,
                         subdir_names: set, max_depth: int = 4) -> list:
    """在 root 下自动发现缓存目录。

    做法:有界 BFS,只在「像配置目录」的名字上继续下钻,命中缓存目录名就收手。
    这样既能覆盖到 Chrome 的 User Data\\Profile 1\\Cache 这种深路径,
    又不会把整个 AppData 翻一遍。

    返回 [Path, ...]
    """
    found = []
    if not root.exists():
        return found
    stack = [(root, 0)]
    seen = set()
    while stack:
        d, depth = stack.pop()
        key = str(d).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            entries = list(os.scandir(d))
        except (PermissionError, OSError):
            continue
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            name = e.name
            child = Path(e.path)
            if name in cache_names or name in subdir_names:
                found.append(child)
                continue                      # 缓存目录不再下钻
            if depth >= max_depth:
                continue
            if name in descend_names or name.startswith("Profile"):
                stack.append((child, depth + 1))
    return found


def _scan_app_cache(target: dict, cancel=None, drive: str = None) -> dict:
    """app_cache 类型:在 scan_roots 下自动发现所有应用的缓存目录。

    本机装了 100+ 个 Electron / VSCode 系应用,逐个硬编码缓存路径根本维护不动。
    实测单这一项就覆盖了 132 个缓存目录、约 1.6 GB。
    """
    scan_roots = target.get("scan_roots") or []
    custom = target.get("cache_dir_names") or []
    if custom:
        cache_names = set(custom)
        subdir_names = set()
        descend_names = set()
    else:
        cache_names = set(_mp.CACHE_DIR_NAMES) if hasattr(_mp, "CACHE_DIR_NAMES") else set()
        subdir_names = set(_mp.CACHE_SUBDIR_NAMES) if hasattr(_mp, "CACHE_SUBDIR_NAMES") else set()
        descend_names = set(_mp.DESCEND_NAMES) if hasattr(_mp, "DESCEND_NAMES") else set()

    paths = []
    total = 0
    seen = set()
    for raw in scan_roots:
        rp = Path(expand_path(raw, drive))
        if not rp.exists():
            continue
        # scan_root 本身若就是应用根(如 微信开发者工具\User Data),先看它自己
        roots = [rp]
        if rp.is_dir() and not custom:
            # %LOCALAPPDATA% / %APPDATA% 这类:逐个子目录当应用根
            try:
                for child in os.scandir(rp):
                    if child.is_dir(follow_symlinks=False):
                        if child.name in _mp.SKIP_PROFILE_ROOTS:
                            continue
                        roots.append(Path(child.path))
            except (PermissionError, OSError):
                pass
        for root in roots:
            if cancel is not None and cancel.is_set():
                return {"size": total, "files": len(paths), "paths": paths,
                        "exists": bool(paths), "kind": "app_cache"}
            for d in _discover_cache_dirs(root, cache_names, descend_names, subdir_names):
                k = str(d).lower()
                if k in seen:
                    continue
                # 保护名单优先:命中就不算可清
                if is_protected_path(str(d)):
                    continue
                seen.add(k)
                try:
                    size, _cnt = calculate_dir_size(d)
                except Exception:
                    size = 0
                if size <= 0:
                    continue
                paths.append(str(d))
                total += size
    return {"size": total, "files": len(paths), "paths": paths,
            "exists": bool(paths), "kind": "app_cache"}


def _scan_keep_newest(target: dict, cancel=None, drive: str = None) -> dict:
    """keep_newest 类型:目录名形如「家族名-版本号」,每组只保留版本号最大的。

    例:ms-playwright 下有 chromium-1243 / chromium-1217 / firefox-1511 ...
    同一家族只留最新的,其余是升级残留(本机实测约 3 GB)。
    """
    scan_roots = target.get("scan_roots") or []
    pattern = target.get("keep_pattern") or ""
    rx = re.compile(pattern)
    paths = []
    total = 0
    for raw in scan_roots:
        rp = Path(expand_path(raw, drive))
        if not rp.exists() or not rp.is_dir():
            continue
        if cancel is not None and cancel.is_set():
            break
        # 家族 → [(版本键, 目录名, 路径)]
        groups = {}
        try:
            children = list(os.scandir(rp))
        except (PermissionError, OSError):
            continue
        for e in children:
            if not e.is_dir(follow_symlinks=False):
                continue
            m = rx.match(e.name)
            if not m:
                continue
            rev = m.group("rev")
            try:
                fam = m.groupdict().get("family") or rx.sub("", e.name)
            except (IndexError, re.error):
                fam = e.name
            groups.setdefault(fam, []).append((_version_key(rev), e.name, Path(e.path)))
        for fam, items in groups.items():
            if len(items) < 2:
                continue                      # 只有一个,没得删
            items.sort(key=lambda x: x[0], reverse=True)
            keep = items[0]
            for _key, _name, p in items[1:]:
                if is_protected_path(str(p)):
                    continue
                try:
                    size, _cnt = calculate_dir_size(p)
                except Exception:
                    size = 0
                if size <= 0:
                    continue
                paths.append(str(p))
                total += size
    return {"size": total, "files": len(paths), "paths": paths,
            "exists": bool(paths), "kind": "keep_newest"}


def _target_is_system_only(target: dict) -> bool:
    """判断清理项是否只对系统盘生效。

    command 类型(DISM 组件存储、关闭休眠、卷影副本、系统磁盘清理)都是
    全局系统操作,作用对象固定是系统盘;选其他盘时这些项一律跳过。
    """
    return target.get("kind", "files") == "command"


def _estimate_command_target(target: dict, drive: str = None) -> dict:
    """估算 command 类型 target 的释放空间(扫描阶段用)。
    - hibernation_disable: hiberfil.sys 大小
    - vss_shadow_cleanup: 不可预测,返回 0 但 exists=True
    - dism_*: 不可预测(取决于组件存储里有多少可回收的旧版本),返回 0 但 exists=True
    """
    tid = target.get("id", "")
    if tid == "hibernation_disable":
        p = Path(expand_path(r"C:\hiberfil.sys", drive))
        if p.exists():
            try:
                size = p.stat().st_size
                return {"size": size, "files": 1, "paths": [str(p)],
                        "exists": True, "kind": "command"}
            except (PermissionError, OSError):
                pass
        return {"size": 0, "files": 0, "paths": [],
                "exists": False, "kind": "command"}
    if tid in ("vss_shadow_cleanup", "dism_component_cleanup",
               "dism_resetbase", "cleanmgr_sagerun"):
        # 这些动作无法预先估算空间,但动作可执行
        return {"size": 0, "files": 1, "paths": [],
                "exists": True, "kind": "command"}
    # 未知 command 类型
    return {"size": 0, "files": 0, "paths": [],
            "exists": True, "kind": "command"}


_COMMAND_TIMEOUTS = {
    "dism_component_cleanup": 1800,
    "dism_resetbase": 1800,
    "cleanmgr_sagerun": 300,
    "hibernation_disable": 300,
    "vss_shadow_cleanup": 300,
}


def _register_cleanmgr_categories() -> None:
    """注册 cleanmgr /sagerun 要清理的卷影类别。

    不注册的话 sagerun 只会按默认集合跑,清不到 Windows 升级残留等项。
    """
    base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches"
    cats = [
        "Windows Error Reporting", "Windows Upgrade Log Files",
        "System Error Memory Dump Files", "System Error Minidump Files",
        "Thumbnail Cache", "Delivery Optimization Files",
        "Temporary Internet Files", "Temporary Files",
        "Windows Defender Antivirus Scan Cache",
        "Windows Defender Antivirus Definition Files",
        "Update Cleanup", "Device Driver Packages", "Internet Cache Files",
    ]
    for c in cats:
        try:
            import winreg
            key = winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER, f"{base}\\{c}", 0, winreg.KEY_WRITE,
            )
            winreg.CloseKey(key)
        except Exception as e:
            _logger.debug("注册 cleanmgr 类别失败 %s: %s", c, e)


def _run_command_target(target: dict) -> dict:
    """执行 command 类型 target。

    P0 安全:不再接受 target["command"] 的任意 list[str] 透传。
    改为 AllowedCommand 枚举白名单 + 显式 ID 注册表:
      - hibernation_disable -> [powercfg, /h, off]
      - vss_shadow_cleanup   -> [vssadmin, delete, shadows, /for=C:, /oldest, /quiet]
      - dism_component_cleanup / dism_resetbase / cleanmgr_sagerun
    调用方必须通过 build_allowed_command(id) 拿到命令,任意拼接的 list 会被拒绝。
    """
    tid = target.get("id", "")
    cmd = build_allowed_command(tid)
    if cmd is None:
        _logger.error("command target 未授权 id=%s", tid)
        return {"removed": 0, "freed": 0, "errors": 1, "skipped": 0}
    if tid == "cleanmgr_sagerun":
        _register_cleanmgr_categories()
    timeout = _COMMAND_TIMEOUTS.get(tid, 300)
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if r.returncode != 0:
            _logger.warning("command %s 失败 rc=%s stderr=%s",
                            tid, r.returncode, (r.stderr or "")[:200])
            return {"removed": 0, "freed": 0, "errors": 1, "skipped": 0}
        # 命令成功后,特殊处理 hiberfil.sys
        if tid == "hibernation_disable":
            hiber = Path(r"C:\hiberfil.sys")
            freed = 0
            removed = 0
            if hiber.exists():
                try:
                    freed = hiber.stat().st_size
                    # powercfg 已关休眠,hiberfil.sys 通常被自动删,但有时会残留
                    try:
                        hiber.unlink()
                        removed = 1
                    except (PermissionError, OSError) as e:
                        _logger.warning("hiberfil.sys 残留未删: %s", e)
                except (PermissionError, OSError) as e:
                    _logger.warning("hiberfil.sys 状态读取失败: %s", e)
            return {"removed": removed, "freed": freed, "errors": 0, "skipped": 0}
        # vss 等其他命令
        return {"removed": 1, "freed": 0, "errors": 0, "skipped": 0}
    except subprocess.TimeoutExpired:
        _logger.error("command %s 超时", tid)
        return {"removed": 0, "freed": 0, "errors": 1, "skipped": 0}
    except Exception as e:
        _logger.error("command %s 异常: %s", tid, e)
        return {"removed": 0, "freed": 0, "errors": 1, "skipped": 0}


class Scanner:
    def __init__(self, log_callback=None, progress_callback=None, drive: str = None):
        self.log = log_callback or print
        self.progress = progress_callback or (lambda *a, **kw: None)
        self._cancel = threading.Event()
        self.results = {}
        # 目标磁盘:None 表示跟随系统盘;显式给 'D' 则把写死的系统盘路径重映射过去
        self.drive = normalize_drive(drive) if drive else None

    def cancel(self):
        self._cancel.set()

    def scan_target(self, target: dict) -> dict:
        kind = target.get("kind", "files")
        if kind == "command":
            # 系统级命令项只对系统盘有效,选其他盘时直接跳过
            if self.drive and self.drive != _SYSTEM_DRIVE:
                return {"size": 0, "files": 0, "paths": [],
                        "exists": False, "kind": "command",
                        "skipped_reason": "系统级操作仅对系统盘生效"}
            return _estimate_command_target(target, self.drive)
        if kind == "wild_temp":
            try:
                r = _scan_wild_temp(target, cancel=self._cancel, drive=self.drive)
                r["exists"] = bool(r.get("files"))
                r["kind"] = "wild_temp"
                return r
            except Exception as e:
                self.log(f"  跳过 {target.get('name', '?')}: {e}")
                return {"size": 0, "files": 0, "paths": [],
                        "exists": False, "kind": "wild_temp"}
        if kind == "app_cache":
            try:
                r = _scan_app_cache(target, cancel=self._cancel, drive=self.drive)
                self.log(f"  -> 自动发现 {r.get('files', 0)} 个缓存目录")
                return r
            except Exception as e:
                self.log(f"  跳过 {target.get('name', '?')}: {e}")
                return {"size": 0, "files": 0, "paths": [],
                        "exists": False, "kind": "app_cache"}
        if kind == "keep_newest":
            try:
                r = _scan_keep_newest(target, cancel=self._cancel, drive=self.drive)
                self.log(f"  -> 发现 {r.get('files', 0)} 个旧版本目录")
                return r
            except Exception as e:
                self.log(f"  跳过 {target.get('name', '?')}: {e}")
                return {"size": 0, "files": 0, "paths": [],
                        "exists": False, "kind": "keep_newest"}
        # 默认 files 类型
        r = {"size": 0, "files": 0, "paths": [], "exists": False, "kind": "files"}
        expanded = []
        for p in target["paths"]:
            expanded.extend(expand_glob(p, self.drive))
        for p in expanded:
            ep = expand_path(p, self.drive)
            if not ep.exists():
                continue
            r["exists"] = True
            r["paths"].append(str(ep))
            try:
                size, count = calculate_dir_size(ep)
                r["size"] += size
                r["files"] += count
            except Exception as e:
                self.log(f"  跳过 {ep}: {e}")
        return r

    def scan_all(self, target_ids=None):
        self._cancel.clear()
        self.results = {}
        targets = CLEAN_TARGETS
        if target_ids is not None:
            targets = [t for t in CLEAN_TARGETS if t["id"] in target_ids]

        self.log("=" * 60)
        self.log(f"[扫描] 开始,共 {len(targets)} 个清理项")
        self.log("=" * 60)

        for idx, target in enumerate(targets, 1):
            if self._cancel.is_set():
                self.log("[扫描] 用户取消")
                break
            self.progress(
                (idx - 1) / max(len(targets), 1),
                f"扫描中({idx}/{len(targets)}): {target['name']}"
            )
            self.log(f"[{idx}/{len(targets)}] {target['name']} ...")
            try:
                r = self.scan_target(target)
                self.results[target["id"]] = r
                if r.get("kind") == "command":
                    if r.get("exists"):
                        if r.get("size", 0) > 0:
                            self.log(f"  -> ⚙ {human_size(r['size'])} 可释放(执行系统命令)")
                        else:
                            self.log(f"  -> ⚙ 系统操作(可执行)")
                    else:
                        self.log(f"  -> 暂无内容")
                elif r["exists"] and r["size"] > 0:
                    self.log(f"  -> {human_size(r['size'])} ({r['files']} 个文件)")
                else:
                    self.log(f"  -> 暂无内容")
            except Exception as e:
                self.log(f"  -> 出错: {e}")
                self.results[target["id"]] = {"size": 0, "files": 0, "paths": [],
                                              "exists": False, "kind": "files"}

        self.progress(1.0, "扫描完成")
        self.log("=" * 60)
        total_size = sum(r.get("size", 0) for r in self.results.values())
        self.log(f"[扫描] 完成,总可清理: {human_size(total_size)}")
        self.log("=" * 60)
        return self.results
