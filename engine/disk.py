"""
engine.disk —— 盘符枚举/重映射、路径展开、容量格式化(零 tkinter 依赖)
=================================================================

搬迁自 cleaner.py 的「盘符处理」整段。ctypes.windll 只在函数体内引用,
模块导入本身在非 Windows 解释器上也不会炸。
"""

import ctypes
import os
import re
from pathlib import Path

from engine.targets import _SYSTEM_DRIVE

# ====================== 盘符处理 ======================

# 垃圾清理页支持选择任意磁盘。这里集中处理「把写死的系统盘路径重映射到目标盘」。



def normalize_drive(drive: str) -> str:
    """把 'd' / 'D:' / 'D:\\' 统一成 'D'。非法输入回落到系统盘。"""
    if not drive:
        return _SYSTEM_DRIVE
    ch = str(drive).strip().strip(":\\").upper()[:1]
    if not ch or not ("A" <= ch <= "Z"):
        return _SYSTEM_DRIVE
    return ch


def list_drives() -> list:
    """枚举本机可用盘符。

    GetDriveTypeW 返回值:
      0 = DRIVE_UNKNOWN,1 = DRIVE_NO_ROOT_DIR(盘符不存在),2 = DRIVE_REMOVABLE,
      3 = DRIVE_FIXED,4 = DRIVE_REMOTE,5 = DRIVE_CDROM,6 = DRIVE_RAMDISK
    只保留真正能访问的盘(固定/可移动/网络/内存盘),排除光驱、不存在的盘符,
    以及已断开连接的网络映射盘(GetDriveTypeW 仍返回 DRIVE_REMOTE,但路径不可达)。
    """
    found = []
    for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
        try:
            dtype = ctypes.windll.kernel32.GetDriveTypeW(f"{letter}:\\")
        except Exception:
            dtype = 0
        if dtype in (0, 1, 5):     # UNKNOWN / 不存在 / 光驱
            continue
        try:
            if not os.path.exists(f"{letter}:\\"):
                continue
        except OSError:
            continue
        found.append(letter)
    return found or [_SYSTEM_DRIVE]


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
    """展开环境变量与用户目录。drive 非空时先把系统盘路径重映射到该盘。"""
    raw = remap_drive_path(p, drive) if drive else p
    return Path(os.path.expandvars(os.path.expanduser(raw)))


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
    raw = os.path.expandvars(os.path.expanduser(raw))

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


def get_disk_usage(drive: str = "C") -> dict:
    try:
        free = ctypes.c_ulonglong(0)
        total = ctypes.c_ulonglong(0)
        ctypes.windll.kernel32.GetDiskFreeSpaceExW(
            f"{drive}:\\", None, ctypes.pointer(total), ctypes.pointer(free)
        )
        t, f = total.value, free.value
        return {
            "total": t, "used": t - f, "free": f,
            "percent": (t - f) / t * 100 if t else 0,
        }
    except Exception as e:
        return {"total": 0, "used": 0, "free": 0, "percent": 0, "error": str(e)}
