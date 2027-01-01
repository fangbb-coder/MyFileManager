"""engine.scanner —— 扫描策略与 Scanner(零 tkinter 依赖)

从 cleaner.py 搬迁,行为不变:野生临时文件、应用缓存自动发现、
保留最新版本、命令类目标(cleanmgr / DISM / 休眠)的预估与执行,
以及对外暴露的 Scanner 类。

边界:扫描只读磁盘并统计体量,不做删除;删除一律交给 engine.fs_ops。
"""

import os
import re
import subprocess
import threading
import time
from pathlib import Path

from engine.fs_ops import (
    _path_size, calculate_dir_size, expand_glob, expand_path, human_size,
    scandir_files_parallel,
)
from engine.targets import (
    CLEAN_TARGETS, _SYSTEM_DRIVE, _logger, _mp, build_allowed_command,
    is_protected_path, normalize_drive,
)


# ====================== 清理器(原逻辑保留) ======================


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


# DISM 组件清理的实测耗时:/startcomponentcleanup 约 173s,叠加 /resetbase 约 37s。
# 给足超时,否则会被 subprocess.TimeoutExpired 打断,留下半成品状态。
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
    # hiberfil.sys 的体积要在执行命令前取:powercfg /h off 成功后系统会自己回收它。
    # 这里**不做任何直接删除**(入口外禁止删除,标准 §1.1),
    # 命令没删干净时只提示用户重启后系统自动回收。
    hiber = Path(r"C:\hiberfil.sys")
    hiber_size = 0
    if tid == "hibernation_disable" and hiber.exists():
        hiber_size = _path_size(hiber)
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if r.returncode != 0:
            _logger.warning("command %s 失败 rc=%s stderr=%s",
                            tid, r.returncode, (r.stderr or "")[:200])
            return {"removed": 0, "freed": 0, "errors": 1, "skipped": 0}
        # 命令成功后,特殊处理 hiberfil.sys 的统计
        if tid == "hibernation_disable":
            if hiber.exists():
                _logger.warning(
                    "hiberfil.sys 仍存在(可能被占用),重启后系统会自动回收: %s",
                    hiber,
                )
                return {"removed": 0, "freed": 0, "errors": 0, "skipped": 0}
            return {"removed": 1 if hiber_size else 0, "freed": hiber_size,
                    "errors": 0, "skipped": 0}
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
