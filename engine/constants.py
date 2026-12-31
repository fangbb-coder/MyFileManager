"""
engine.constants —— 引擎公共常量与日志句柄(零 tkinter 依赖)
===========================================================

搬迁自 cleaner.py 的「全局常量 / 日志系统 / 清理白名单常量」三段。
所有引擎子模块共享同一个 logger(`green_cleaner`),日志仍写
%APPDATA%\\GreenCleaner\\green_cleaner.log —— 与拆分前完全一致。

注意:`_APP_DIR` 在导入时就会被建目录,这是原 cleaner.py 的行为,
拆分后保持不变(engine 的 import 因此仍会碰一次文件系统)。
"""

import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path

# ====================== 全局常量 ======================

APP_NAME = "文件管理大师"
APP_VERSION = "1.0"

# ====================== 日志系统 ======================
# 日志写入 %APPDATA%\GreenCleaner\green_cleaner.log
# WARNING/ERROR 关键路径,DEBUG 详细 IO。
_APP_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / "GreenCleaner"
try:
    _APP_DIR.mkdir(parents=True, exist_ok=True)
except Exception:
    # 容错:无权限时退到 home
    _APP_DIR = Path.home() / "GreenCleaner"
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
    except Exception:
        _APP_DIR = Path.cwd() / "GreenCleaner"
        try:
            _APP_DIR.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass

_LOG_FILE = _APP_DIR / "green_cleaner.log"
_logger = logging.getLogger("green_cleaner")
_logger.setLevel(logging.DEBUG)
if not _logger.handlers:
    try:
        _fh = RotatingFileHandler(
            str(_LOG_FILE), maxBytes=2 * 1024 * 1024, backupCount=3,
            encoding="utf-8",
        )
        _fh.setLevel(logging.DEBUG)
        _formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        _fh.setFormatter(_formatter)
        _logger.addHandler(_fh)
    except Exception:
        # 容错:无法写文件时只输出到 stderr
        _sh = logging.StreamHandler()
        _sh.setLevel(logging.WARNING)
        _sh.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        _logger.addHandler(_sh)

def get_logger():
    """对外暴露 logger 实例,供模块内各处调用。"""
    return _logger

# ====================== 清理白名单(常量部分) ======================
# 用户可配置:扩展名 + 路径前缀,清理时会跳过这些。
# 保存在 %APPDATA%\GreenCleaner\whitelist.json
# 兼容旧路径 %APPDATA%\C_Cleaner\whitelist.json(仅当新路径不存在时迁移一次)。

DEFAULT_WHITELIST = {
    "extensions": [".env", ".gitignore", ".htaccess", "id_rsa", "id_dsa"],
    "path_prefixes": [],
}
