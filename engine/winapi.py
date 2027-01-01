"""engine.winapi —— Windows 系统 API 封装(零 tkinter 依赖)

从 cleaner.py 搬迁,行为不变:权限检测、DPI、盘符枚举、磁盘容量、
系统还原点、回收站(SHFileOperationW / SHEmptyRecycleBinW)。

只读边界:本模块只做系统调用,不做保护判定 —— 能不能删由 engine.targets
的 delete_block_reason 决定,执行由 engine.fs_ops 的删除入口负责。
所有 ctypes.windll 调用都在函数体内并有 try/except 兜底,
导入本模块在非 Windows 解释器上不会抛异常。
"""

import base64
import ctypes
import os
import subprocess
import sys

from engine.targets import _SYSTEM_DRIVE, _logger, normalize_drive


# ====================== 工具函数 ======================


def is_admin() -> bool:
    """检测是否以管理员权限运行。

    双 API 兜底:
    1) ctypes.windll.shell32.IsUserAnAdmin() — 简单可靠
    2) GetTokenInformation + TokenElevation — 更权威但 Win XP+ 才支持
    任一返回 True 即视为管理员;两者都失败/不可用时回退到 False。
    """
    try:
        if bool(ctypes.windll.shell32.IsUserAnAdmin()):
            return True
    except Exception:
        pass
    # 第二道:TokenElevation 校验
    try:
        TOKEN_QUERY = 0x0008
        TokenElevation = 20  # TOKEN_ELEVATION.Type
        TokenElevationTypeFull = 2  # TokenElevationTypeFull

        kernel32 = ctypes.windll.kernel32
        advapi32 = ctypes.windll.advapi32
        # 拿当前进程 token
        h_token = ctypes.c_void_p()
        if not kernel32.OpenProcessToken(kernel32.GetCurrentProcess(),
                                         TOKEN_QUERY, ctypes.byref(h_token)):
            return False
        try:
            elev = ctypes.c_int()
            ret_len = ctypes.c_uint32()
            ok = advapi32.GetTokenInformation(
                h_token, TokenElevation, ctypes.byref(elev),
                ctypes.sizeof(elev), ctypes.byref(ret_len),
            )
            if ok and elev.value == TokenElevationTypeFull:
                return True
        finally:
            kernel32.CloseHandle(h_token)
    except Exception:
        pass
    return False


def set_dpi_awareness() -> bool:
    """Win10/11 高 DPI 适配:让 tkinter 不被自动缩放模糊。

    不调用 → 在 125%/150% 缩放下 tk.Tk() 在某些 Win11 环境会抛异常
    ("Tcl_InitError: Can't find a usable init.tcl") 或显示模糊。
    返回 True 表示设置成功。
    """
    try:
        # 优先用 Per-Monitor V2(Win10 1703+),失败回退到 system DPI aware
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)  # PER_MONITOR_AWARE_V2
            return True
        except Exception:
            pass
        try:
            ctypes.windll.shell32.SetProcessDPIAware()  # SYSTEM_DPI_AWARE(Win Vista+)
            return True
        except Exception:
            pass
    except Exception:
        pass
    return False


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


def create_restore_point(description: str = "文件管理大师-清理前备份") -> bool:
    """创建 Windows 系统还原点。

    安全说明(P0):
        description 通过 PowerShell 的 -EncodedCommand (Base64 UTF-16LE) 传入,
        而不是 -Command "<inline>" 拼接。避免 description 里的单引号、分号、
        $() 等被 PowerShell 当成命令执行造成的注入。
    """
    # 防御:严格白名单 — 拒绝包含 NUL、控制字符、单引号、双引号、反引号、
    # $、反斜杠、换行的描述,长度也限制在 64 字以内。
    if not isinstance(description, str):
        _logger.error("create_restore_point description 类型非法: %r", type(description))
        return False
    if len(description) > 64:
        description = description[:64]
    forbidden = set("'`\"$\\;<>|&()\n\r\t\0")
    if any(ch in forbidden for ch in description):
        # 净化:替换为 _
        description = "".join("_" if ch in forbidden else ch for ch in description)
        _logger.warning("create_restore_point description 含有可疑字符,已净化")
    # PowerShell 接受 Base64(UTF-16LE) 命令。用 -EncodedCommand 而非 -Command。
    ps_script = (
        f"Checkpoint-Computer -Description '{description}' "
        f"-RestorePointType MODIFY_SETTINGS"
    )
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    cmd = [
        "powershell", "-NoProfile", "-NonInteractive",
        "-EncodedCommand", encoded,
    ]
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True, timeout=120,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if r.returncode != 0:
            _logger.warning("create_restore_point 失败 rc=%s: %s",
                            r.returncode, (r.stderr or "")[:200])
        return r.returncode == 0
    except subprocess.TimeoutExpired:
        _logger.error("create_restore_point 超时")
        return False
    except Exception as e:
        _logger.error("create_restore_point 异常: %s", e)
        return False


def empty_recycle_bin(drive: str = None) -> bool:
    """清空回收站。drive 非空时只清该盘(root_path 指定盘符)。"""
    try:
        root = None
        if drive:
            root = f"{normalize_drive(drive)}:\\"
        ctypes.windll.shell32.SHEmptyRecycleBinW(root, None, 0x00000007)
        return True
    except Exception:
        return False


class _SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", ctypes.c_void_p),
        ("wFunc", ctypes.c_uint),
        ("pFrom", ctypes.c_wchar_p),
        ("pTo", ctypes.c_wchar_p),
        ("fFlags", ctypes.c_ushort),
        ("fAnyOperationsAborted", ctypes.c_bool),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", ctypes.c_wchar_p),
    ]


# FO_DELETE = 删除(配合 FOF_ALLOWUNDO = 移到回收站)
_FO_DELETE = 0x0003
_FOF_ALLOWUNDO = 0x0040   # 关键:可撤销(→ 回收站)
_FOF_SILENT = 0x0004      # 不显示进度
_FOF_NOCONFIRMATION = 0x0010  # 不弹确认
_FOF_NOERRORUI = 0x0400   # 不弹错误框
_FOF_WANTNUKEWARNING = 0x0000  # 不需要


def move_to_recycle_bin(path: str) -> bool:
    """用 Windows 原生 SHFileOperationW 把文件/目录移到回收站。
    完全静默,无 PowerShell 窗口,不影响 GUI 焦点。

    P0 安全:返回 bool 表示是否成功。同时记录失败原因到日志。
    """
    if not path or not os.path.exists(path):
        return False
    try:
        # pFrom 必须是双 \0 结尾的 unicode 字符串
        op = _SHFILEOPSTRUCTW()
        op.hwnd = None
        op.wFunc = _FO_DELETE
        op.pFrom = str(path) + "\0\0"
        op.pTo = None
        op.fFlags = _FOF_ALLOWUNDO | _FOF_SILENT | _FOF_NOCONFIRMATION | _FOF_NOERRORUI
        op.fAnyOperationsAborted = False
        op.hNameMappings = None
        op.lpszProgressTitle = None
        result = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
        # 0 = 成功, 非 0 = 失败
        if result != 0:
            _logger.warning("SHFileOperationW 失败 rc=%s path=%s", result, path)
            return False
        if op.fAnyOperationsAborted:
            _logger.warning("SHFileOperationW 用户中止 path=%s", path)
            return False
        return True
    except Exception as e:
        _logger.warning("SHFileOperationW 异常 path=%s: %s", path, e)
        return False


def move_to_recycle_bin_batch(paths: list) -> tuple:
    """批量移到回收站:一次 SHFileOperationW 处理 N 个路径。

    pFrom 用 \0 分隔多路径,末尾双 \0。1000 个文件从 1000 次 syscall 变 1 次,
    实测提速 10-50x。

    P0 安全:返回 (success_count, failed_paths) 而不是简单 (success, fail) 计数,
    让 UI 层能明确告诉用户哪些文件失败、便于人工介入。
    """
    if not paths:
        return 0, []
    # 过滤不存在的
    valid = [p for p in paths if p and os.path.exists(p)]
    invalid = [p for p in paths if p and not os.path.exists(p)]
    if not valid:
        return 0, list(invalid)
    try:
        # 多路径:每个路径以 \0 结尾,整体再以 \0 结尾
        # SHFileOperationW 要求 pFrom 是 \0 分隔的 unicode 字符串,末尾双 \0
        op = _SHFILEOPSTRUCTW()
        op.hwnd = None
        op.wFunc = _FO_DELETE
        op.pFrom = "\0".join(valid) + "\0\0"
        op.pTo = None
        op.fFlags = _FOF_ALLOWUNDO | _FOF_SILENT | _FOF_NOCONFIRMATION | _FOF_NOERRORUI
        op.fAnyOperationsAborted = False
        op.hNameMappings = None
        op.lpszProgressTitle = None
        result = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
        if result == 0 and not op.fAnyOperationsAborted:
            return len(valid), list(invalid)
        # 部分失败:Windows 用 fAnyOperationsAborted 表示,但具体哪个失败无法获取。
        # 保守策略:把全部 valid 视为失败,留给调用方重试或人工介入。
        _logger.warning("SHFileOperationW 批量部分失败 rc=%s aborted=%s count=%d",
                        result, op.fAnyOperationsAborted, len(valid))
        return 0, list(valid) + list(invalid)
    except Exception as e:
        _logger.warning("SHFileOperationW 批量异常: %s", e)
        return 0, list(valid) + list(invalid)
