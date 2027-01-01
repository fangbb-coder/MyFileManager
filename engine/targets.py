"""engine.targets —— 定义与规则层(零 tkinter 依赖)

本模块只回答两个问题:**有哪些清理项** 与 **哪些路径绝不允许删**。
所有符号都从 cleaner.py 原样搬迁,行为不变:

  1. 本机档案 machine_profile 的加载与保守模式(fail-closed,strict_env 规则保留)
  2. 全局常量与日志句柄(仍写 %APPDATA%\\GreenCleaner\\green_cleaner.log)
  3. 清理项数据模型 CleanTarget / Level / Kind 与 _CLEAN_TARGET_SPECS → CLEAN_TARGETS
  4. 用户白名单读写与 sanitize(P0 安全:路径前缀校验、旧配置迁移)
  5. 删除策略 DeletePolicy / DeleteResult / DeleteContext(默认回收站,不跨会话记忆)
  6. 保护判定:路径归一化 _norm_key → 系统目录硬拒绝 → 保护名单(fail-closed)

边界:本模块不执行任何删除、不遍历磁盘,只做判定与数据定义。
"""

import json
import logging
import ntpath
import os
import re
import shutil
import sys
from dataclasses import dataclass, field
from enum import Enum
from logging.handlers import RotatingFileHandler
from pathlib import Path


# ====================== 本机档案(可选依赖) ======================
# machine_profile.py 与 cleaner.py 同目录。加载时执行规则硬校验:
# 未知变量 / 非法路径 / keep_pattern 编译失败 → ValueError。
# 此时降级为保守模式(fail-closed),但**诊断信息必须保留**:
# _PROFILE_IMPORT_ERROR 会同时进日志、CLI 输出与 UI 横幅,
# 不允许静默吞成一句「保护档案未加载」。
# 加载状态:ok / missing(文件不存在) / invalid(校验不通过)。
# 两种失败原因在 UI/CLI 上必须区分:「没装档案」和「档案写错了」,
# 后者要直接给出校验诊断首行(带条目编号),否则用户不知道该改哪里。
_PROFILE_LOAD_STATE = "ok"
_PROFILE_IMPORT_ERROR = ""
try:
    import machine_profile as _mp
except ModuleNotFoundError:                          # pragma: no cover
    _mp = None
    _PROFILE_LOAD_STATE = "missing"
except Exception as _exc:                            # pragma: no cover
    _mp = None
    _PROFILE_LOAD_STATE = "invalid"
    _PROFILE_IMPORT_ERROR = f"{type(_exc).__name__}: {_exc}"
    logging.getLogger("cleaner").error(
        "本机保护档案导入失败,进入保守模式: %s", _PROFILE_IMPORT_ERROR,
        exc_info=True,
    )
else:
    try:
        # Windows 上要求所有 %VAR% 都能解析(标准 §2.3.4 的最终口径);
        # Linux CI 没有 %APPDATA%,只校验变量名与路径形态,
        # 未解析的规则由运行期 fail-closed 尾巴匹配兜底。
        _mp.validate_rules(strict_env=(sys.platform == "win32"))
    except Exception as _exc:                        # pragma: no cover
        _mp = None
        _PROFILE_LOAD_STATE = "invalid"
        _PROFILE_IMPORT_ERROR = f"{type(_exc).__name__}: {_exc}"
        # 完整诊断(含每个出错条目)进日志;UI 只显示首行
        logging.getLogger("cleaner").error(
            "本机保护档案校验失败,进入保守模式:\n%s", _PROFILE_IMPORT_ERROR,
        )


class _NullProfile:
    """machine_profile 缺失时的降级替身 —— **保守模式**。

    保护档案读不到 = 无法确认哪些路径不能删,按 fail-closed 一律视为受保护:
    此时只会「什么都不删」,绝不会「零保护 + 全功能」(标准 §2.2.2)。
    UI/日志必须显式提示,并禁止 advanced 档操作。
    """

    PROFILE_VERSION = "0.0"
    PROFILE_BUILT = "-"
    PROFILE_NOTE = "未找到 machine_profile.py,已进入保守模式(拒绝删除,禁用高级项)"
    CONSERVATIVE_MODE = True

    @staticmethod
    def detect_machine():
        return {"matched": False, "detected_apps": [], "hostname": "", "username": ""}

    @staticmethod
    def protect_prefixes(prefixes=None):
        return []

    @staticmethod
    def allowlist_paths(allowlist=None):
        return []

    @staticmethod
    def is_allowlisted(path, **kwargs):
        return False

    @staticmethod
    def is_protected(path, **kwargs):
        # fail-closed:没有保护档案时一律受保护
        return True

    @staticmethod
    def validate_rules(**kwargs):
        return None

    @staticmethod
    def unresolved_prefixes():
        return []

    @staticmethod
    def locked_app_hint(path):
        return ""

    @staticmethod
    def machine_target_specs():
        return []

    # 档案缺失时的兜底常量(app_cache 自动发现用)
    CACHE_DIR_NAMES = frozenset({"Cache", "Code Cache", "GPUCache", "DawnCache",
                                 "ShaderCache", "blob_storage", "CachedData",
                                 "CachedExtensionVSIXs", "Crashpad", "logs"})
    CACHE_SUBDIR_NAMES = frozenset({"CacheStorage", "ScriptCache"})
    DESCEND_NAMES = frozenset({"User Data", "Default", "Partitions", "WebStorage",
                               "Network", "Service Worker"})
    SKIP_PROFILE_ROOTS = frozenset({"Programs", "Microsoft", "Temp", "TempState"})

    @staticmethod
    def expand(path):
        return os.path.normpath(os.path.expandvars(os.path.expanduser(path)))


if _mp is None:
    _mp = _NullProfile()


def profile_conservative() -> bool:
    """当前是否处于「保护档案未加载」的保守模式。"""
    return bool(getattr(_mp, "CONSERVATIVE_MODE", False))


def profile_diagnostic() -> str:
    """保护档案校验失败的完整诊断(含条目编号);空串表示正常或档案缺失。"""
    return _PROFILE_IMPORT_ERROR or ""


def profile_missing() -> bool:
    """保守模式是否由「machine_profile.py 不存在」引起(而非校验失败)。"""
    return _PROFILE_LOAD_STATE == "missing"


def profile_note() -> str:
    """保守模式的一句话说明:区分「缺失」与「校验失败」。"""
    if profile_conservative():
        if _PROFILE_LOAD_STATE == "invalid":
            first = (_PROFILE_IMPORT_ERROR or "未知校验错误").splitlines()[0]
            return f"保护档案校验失败:{first}"
        if _PROFILE_LOAD_STATE == "missing":
            return "未找到 machine_profile.py,已进入保守模式(拒绝删除,禁用高级项)"
    return getattr(_mp, "PROFILE_NOTE", "") or ""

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
_logger.propagate = False


def get_logger():
    """对外暴露 logger 实例,供模块内各处调用。"""
    return _logger


# ====================== CLEAN_TARGETS 数据模型 ======================
# 质量改进:把清理项从 dict 列表改为 dataclass + 枚举,
# 启动时 assert all_targets_valid(),任何缺字段/非法 kind/level 立即崩。

from dataclasses import dataclass, field
from enum import Enum


class Level(str, Enum):
    """清理档位。继承 str 让 Level.SAFE == "safe" 为 True,便于向后兼容 dict 风格的访问。"""
    SAFE = "safe"
    CAUTION = "caution"
    ADVANCED = "advanced"
    LOCAL = "local"     # 本机专属(按这台电脑实测定制,默认勾选)


class Kind(str, Enum):
    """清理项的执行类型。"""
    FILES = "files"
    WILD_TEMP = "wild_temp"
    COMMAND = "command"
    APP_CACHE = "app_cache"        # 在应用根目录下自动发现缓存子目录
    KEEP_NEWEST = "keep_newest"    # 目录名带版本号,每组只保留最新,其余可清


@dataclass
class CleanTarget:
    """单个清理项的数据模型。

    字段:
      id              唯一标识
      name            UI 显示名
      level           safe/caution/advanced/local(枚举)
      desc            描述(UI tooltip / 日志)
      kind            files / wild_temp / command / app_cache / keep_newest(枚举)
      paths           files 类型使用
      roots           wild_temp 类型使用
      patterns        wild_temp 类型使用(文件名通配)
      min_age_days    wild_temp 年龄阈值(天)
      min_size        wild_temp 大小阈值(字节)
      command_id      command 类型:AllowedCommand 表里的注册 id
      source          builtin(通用) / machine(本机档案) —— UI 上打标
      scan_roots      app_cache / keep_newest 类型:扫描根目录
      cache_dir_names app_cache 类型:要识别的缓存目录名(留空=用档案默认集)
      keep_pattern    keep_newest 类型:版本目录名正则(需含命名组 rev)
    """
    id: str
    name: str
    level: Level
    desc: str
    kind: Kind = Kind.FILES
    paths: list = field(default_factory=list)
    roots: list = field(default_factory=list)
    patterns: list = field(default_factory=list)
    min_age_days: int = 7
    min_size: int = 50 * 1024 * 1024
    command_id: str = ""
    source: str = "builtin"
    scan_roots: list = field(default_factory=list)
    cache_dir_names: list = field(default_factory=list)
    keep_pattern: str = ""

    def __post_init__(self):
        # 容忍字符串入参(原 dict 是字符串)
        if isinstance(self.level, str):
            try:
                self.level = Level(self.level)
            except ValueError:
                raise ValueError(f"非法 level: {self.level!r} (id={self.id})")
        if isinstance(self.kind, str):
            try:
                self.kind = Kind(self.kind)
            except ValueError:
                raise ValueError(f"非法 kind: {self.kind!r} (id={self.id})")
        if not self.id or not isinstance(self.id, str):
            raise ValueError("CleanTarget 缺 id")
        if self.kind == Kind.FILES and not self.paths:
            raise ValueError(f"files 类型缺 paths: id={self.id}")
        if self.kind == Kind.WILD_TEMP:
            if not self.roots and not self.paths:
                raise ValueError(f"wild_temp 缺 roots/paths: id={self.id}")
            if not self.patterns:
                raise ValueError(f"wild_temp 缺 patterns: id={self.id}")
        if self.kind == Kind.COMMAND:
            if not self.command_id:
                raise ValueError(f"command 类型必须显式提供 command_id: id={self.id}")
            if build_allowed_command(self.command_id) is None:
                raise ValueError(f"command_id 未授权: {self.command_id!r} (id={self.id})")
        if self.kind == Kind.APP_CACHE:
            if not self.scan_roots:
                raise ValueError(f"app_cache 缺 scan_roots: id={self.id}")
        if self.kind == Kind.KEEP_NEWEST:
            if not self.scan_roots:
                raise ValueError(f"keep_newest 缺 scan_roots: id={self.id}")
            if not self.keep_pattern:
                raise ValueError(f"keep_newest 缺 keep_pattern: id={self.id}")
            if "rev" not in self.keep_pattern:
                raise ValueError(f"keep_newest 的 pattern 必须含命名组 rev: id={self.id}")

    # 向后兼容:原有 dict 风格的访问 `t["id"]` / `t.get("level")` / `t.get("kind", "files")` 全部沿用
    def __getitem__(self, key):
        if key == "command":
            # 兼容旧字段访问;返回 AllowedCommand 解析结果
            return build_allowed_command(self.command_id) or []
        if not isinstance(key, str):
            # 阻止 Python 把本类当 iterable 回退迭代(否则 `x in t` 会调 t[0] 崩)
            raise TypeError(f"CleanTarget 索引必须为字符串,实际 {type(key).__name__}")
        return getattr(self, key)

    def get(self, key, default=None):
        try:
            return self[key]
        except AttributeError:
            return default

    def __contains__(self, key):
        # 让 `"id" in t` / `"paths" in t` 这类检查按字段名判断,不触发 iterable 回退
        if not isinstance(key, str):
            return False
        return hasattr(self, key)


def all_targets_valid(targets) -> bool:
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


# ====================== 命令白名单枚举(P0 安全) ======================
# 必须在 CleanTarget.__post_init__ 之前定义,否则 CLEAN_TARGETS 校验时找不到。

class AllowedCommand:
    """命令白名单:任何 command target 的执行命令只能从这张表构造。

    设计目的:阻断「任意 list[str] 透传到 subprocess.run」这一类注入面。
    CLEAN_TARGETS 里 command 类型只能填 command_id(字符串),实际命令通过
    build_allowed_command(id) 解析得到。
    """
    POWERCFG_HIBERNATION_OFF = ("hibernation_disable", "powercfg", "/h", "off")
    VSSADMIN_DELETE_SHADOWS_OLDEST = (
        "vss_shadow_cleanup",
        "vssadmin", "delete", "shadows", "/for=C:", "/oldest", "/quiet",
    )
    # 2026-10-22 实战补充:WinSxS 与系统自带磁盘清理。
    # DISM 两条的耗时参考:/startcomponentcleanup 约 173s,叠加 /resetbase 约 37s。
    DISM_COMPONENT_CLEANUP = (
        "dism_component_cleanup",
        "dism", "/online", "/cleanup-image", "/startcomponentcleanup", "/norestart",
    )
    DISM_RESETBASE = (
        "dism_resetbase",
        "dism", "/online", "/cleanup-image", "/startcomponentcleanup",
        "/resetbase", "/norestart",
    )
    CLEANMGR_SAGERUN = ("cleanmgr_sagerun", "cleanmgr", "/sagerun:8888", "/verylowdisk")

    _TABLE = {}

    @classmethod
    def _build_table(cls):
        if cls._TABLE:
            return
        for attr in dir(cls):
            if attr.startswith("_") or not attr.isupper():
                continue
            val = getattr(cls, attr, None)
            if not (isinstance(val, tuple) and len(val) >= 3 and isinstance(val[0], str)):
                continue
            cid = val[0]
            cls._TABLE[cid] = list(val[1:])

    @classmethod
    def all(cls):
        cls._build_table()
        return dict(cls._TABLE)


def build_allowed_command(command_id: str):
    """根据 command_id 拿到白名单命令(冻结 list 副本)。

    返回 None 表示该 id 未授权。
    """
    table = AllowedCommand.all()
    if command_id not in table:
        return None
    return list(table[command_id])


# ====================== 清理项配置 ======================

# level 含义:
#   "safe"     = 默认勾选,删除不影响系统功能
#   "caution"  = 默认不勾,可能影响加速或占用大量空间
#   "advanced" = 默认不勾,需展开高级区才能看到,操作更激进或针对系统组件
_CLEAN_TARGET_SPECS = [
    # ====== 一、安全项(默认勾选) ======
    {
        "id": "user_temp",
        "name": "用户临时文件夹",
        "paths": ["%TEMP%", "%TMP%", r"%LOCALAPPDATA%\Temp"],
        "level": "safe",
        "desc": "软件运行产生的临时文件,通常可安全删除",
    },
    {
        "id": "windows_temp",
        "name": "Windows 临时文件夹",
        "paths": [r"C:\Windows\Temp"],
        "level": "safe",
        "desc": "系统级临时目录",
    },
    {
        "id": "thumb_cache",
        "name": "缩略图缓存",
        "paths": [r"%LOCALAPPDATA%\Microsoft\Windows\Explorer"],
        "level": "safe",
        "desc": "资源管理器缩略图,删除后自动重建",
    },
    {
        "id": "dx_shader",
        "name": "DirectX 着色器缓存",
        "paths": [
            r"%LOCALAPPDATA%\D3DSCache",
            r"C:\Windows\System32\DriverStore\Temp",
        ],
        "level": "safe",
        "desc": "GPU 着色器编译缓存",
    },
    {
        "id": "wer_reports",
        "name": "Windows 错误报告",
        "paths": [
            r"C:\ProgramData\Microsoft\Windows\WER",
            r"%LOCALAPPDATA%\Microsoft\Windows\WER",
        ],
        "level": "safe",
        "desc": "崩溃/错误日志",
    },
    {
        "id": "edge_cache",
        "name": "Edge 浏览器缓存",
        "paths": [
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Cache",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Code Cache",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\GPUCache",
        ],
        "level": "safe",
        "desc": "Edge 浏览器缓存(关闭浏览器后清理更彻底)",
    },
    {
        "id": "chrome_cache",
        "name": "Chrome 浏览器缓存",
        "paths": [
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Cache",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Code Cache",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\GPUCache",
        ],
        "level": "safe",
        "desc": "Chrome 浏览器缓存(需关闭 Chrome)",
    },
    {
        "id": "ms_store_cache",
        "name": "Microsoft Store 缓存",
        "paths": [r"%LOCALAPPDATA%\Packages\Microsoft.WindowsStore_*\LocalCache"],
        "level": "safe",
        "desc": "应用商店缓存",
    },
    {
        "id": "firefox_cache",
        "name": "Firefox 浏览器缓存",
        "paths": [
            r"%LOCALAPPDATA%\Mozilla\Firefox\Profiles\*\cache2",
            r"%LOCALAPPDATA%\Mozilla\Firefox\Profiles\*\thumbnails",
            r"%LOCALAPPDATA%\Mozilla\Firefox\Profiles\*\OfflineCache",
        ],
        "level": "safe",
        "desc": "Firefox 缓存(关闭 Firefox 后清理更彻底)",
    },
    {
        "id": "edge_deep_cache",
        "name": "Edge 浏览器深度缓存",
        "paths": [
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\IndexedDB",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Service Worker",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Storage",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\File System",
        ],
        "level": "safe",
        "desc": "Edge IndexedDB / Service Worker / 本地存储(可释放数 GB)",
    },
    {
        "id": "chrome_deep_cache",
        "name": "Chrome 浏览器深度缓存",
        "paths": [
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\IndexedDB",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Service Worker",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Storage",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\File System",
        ],
        "level": "safe",
        "desc": "Chrome IndexedDB / Service Worker / 本地存储(可释放数 GB)",
    },
    {
        "id": "vscode_cache",
        "name": "VSCode 缓存",
        "paths": [
            r"%APPDATA%\Code\Cache",
            r"%APPDATA%\Code\CachedData",
            r"%APPDATA%\Code\CachedExtensions",
            r"%APPDATA%\Code\GPUCache",
            r"%APPDATA%\Code\logs",
            r"%APPDATA%\Code\Service Worker",
            r"%APPDATA%\Code\Code Cache",
            r"%APPDATA%\Code\Crashpad",
        ],
        "level": "safe",
        "desc": "VSCode 运行时缓存,关闭 VSCode 后可清理",
    },
    {
        "id": "user_crashdumps",
        "name": "用户级崩溃转储",
        "paths": [
            r"%LOCALAPPDATA%\CrashDumps",
            r"%LOCALAPPDATA%\Microsoft\Windows\WER\ReportQueue",
            r"%LOCALAPPDATA%\Microsoft\Windows\WER\ReportArchive",
            r"%LOCALAPPDATA%\Microsoft\Windows\WER\Temp",
        ],
        "level": "safe",
        "desc": "应用崩溃时生成的 .dmp 文件,可能很大",
    },
    {
        "id": "icon_cache",
        "name": "图标缓存",
        "paths": [
            r"%LOCALAPPDATA%\IconCache.db",
            r"%LOCALAPPDATA%\Microsoft\Windows\Explorer\iconcache*",
        ],
        "level": "safe",
        "desc": "系统图标缓存,删除后自动重建",
    },
    {
        "id": "diagnostic",
        "name": "诊断数据",
        "paths": [
            r"%LOCALAPPDATA%\Microsoft\Windows\Diagnostic",
            r"%LOCALAPPDATA%\Microsoft\Windows\WER\Temp",
        ],
        "level": "safe",
        "desc": "Windows 诊断跟踪数据",
    },
    {
        "id": "notifications",
        "name": "通知缓存",
        "paths": [r"%LOCALAPPDATA%\Microsoft\Windows\Notifications"],
        "level": "safe",
        "desc": "Win11 通知中心缓存(可恢复丢失通知)",
    },
    {
        "id": "wmp_cache",
        "name": "Windows Media Player 缓存",
        "paths": [
            r"%LOCALAPPDATA%\Microsoft\Windows Media",
            r"%APPDATA%\Microsoft\Windows Media Player",
        ],
        "level": "safe",
        "desc": "WMP 临时文件",
    },
    {
        "id": "recent",
        "name": "最近访问快捷方式",
        "paths": [r"%APPDATA%\Microsoft\Windows\Recent"],
        "level": "safe",
        "desc": "资源管理器「最近」跳转列表(.lnk 快捷方式)",
    },
    {
        "id": "spotify_cache",
        "name": "Spotify 缓存",
        "paths": [
            r"%LOCALAPPDATA%\Spotify\Data",
            r"%LOCALAPPDATA%\Spotify\Storage",
        ],
        "level": "safe",
        "desc": "Spotify 离线歌曲 / 临时数据(关闭 Spotify 后清理)",
    },
    {
        "id": "slack_cache",
        "name": "Slack 缓存",
        "paths": [
            r"%APPDATA%\Slack\Cache",
            r"%APPDATA%\Slack\Code Cache",
            r"%APPDATA%\Slack\GPUCache",
        ],
        "level": "safe",
        "desc": "Slack 客户端缓存(关闭 Slack 后清理)",
    },
    {
        "id": "discord_cache",
        "name": "Discord 缓存",
        "paths": [
            r"%APPDATA%\discord\Cache",
            r"%APPDATA%\discord\Code Cache",
            r"%APPDATA%\discord\GPUCache",
        ],
        "level": "safe",
        "desc": "Discord 客户端缓存(关闭 Discord 后清理)",
    },
    {
        "id": "zoom_cache",
        "name": "Zoom 缓存",
        "paths": [r"%APPDATA%\Zoom\data"],
        "level": "safe",
        "desc": "Zoom 客户端缓存",
    },
    {
        "id": "steam_cache",
        "name": "Steam 缓存",
        "paths": [
            r"%LOCALAPPDATA%\Steam\htmlcache",
            r"%LOCALAPPDATA%\Steam\CachedData",
        ],
        "level": "safe",
        "desc": "Steam 客户端网页缓存",
    },
    # ====== 一-2、新增浏览器 ======
    {
        "id": "brave_cache",
        "name": "Brave 浏览器缓存",
        "paths": [
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Default\Cache",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Default\Code Cache",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Default\GPUCache",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Default\IndexedDB",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Default\Service Worker",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Default\Storage",
        ],
        "level": "safe",
        "desc": "Brave 浏览器全套缓存(关闭 Brave 后清理更彻底)",
    },
    {
        "id": "opera_cache",
        "name": "Opera 浏览器缓存",
        "paths": [
            r"%LOCALAPPDATA%\Opera Software\Opera Stable\Cache",
            r"%LOCALAPPDATA%\Opera Software\Opera Stable\Code Cache",
            r"%LOCALAPPDATA%\Opera Software\Opera Stable\GPUCache",
            r"%APPDATA%\Opera Software\Opera Stable\IndexedDB",
        ],
        "level": "safe",
        "desc": "Opera 稳定版浏览器缓存",
    },
    {
        "id": "opera_gx_cache",
        "name": "Opera GX 浏览器缓存",
        "paths": [
            r"%LOCALAPPDATA%\Opera Software\Opera GX Stable\Cache",
            r"%LOCALAPPDATA%\Opera Software\Opera GX Stable\Code Cache",
            r"%LOCALAPPDATA%\Opera Software\Opera GX Stable\GPUCache",
        ],
        "level": "safe",
        "desc": "Opera GX 游戏浏览器缓存",
    },
    {
        "id": "vivaldi_cache",
        "name": "Vivaldi 浏览器缓存",
        "paths": [
            r"%LOCALAPPDATA%\Vivaldi\User Data\Default\Cache",
            r"%LOCALAPPDATA%\Vivaldi\User Data\Default\Code Cache",
            r"%LOCALAPPDATA%\Vivaldi\User Data\Default\GPUCache",
            r"%LOCALAPPDATA%\Vivaldi\User Data\Default\IndexedDB",
        ],
        "level": "safe",
        "desc": "Vivaldi 浏览器缓存",
    },
    {
        "id": "yandex_cache",
        "name": "Yandex 浏览器缓存",
        "paths": [
            r"%LOCALAPPDATA%\Yandex\YandexBrowser\User Data\Default\Cache",
            r"%LOCALAPPDATA%\Yandex\YandexBrowser\User Data\Default\Code Cache",
            r"%LOCALAPPDATA%\Yandex\YandexBrowser\User Data\Default\GPUCache",
        ],
        "level": "safe",
        "desc": "Yandex Browser 缓存",
    },
    # ====== 一-3、新增通信 ======
    {
        "id": "teams_cache",
        "name": "Microsoft Teams 缓存",
        "paths": [
            r"%APPDATA%\Microsoft\Teams\Cache",
            r"%APPDATA%\Microsoft\Teams\Code Cache",
            r"%APPDATA%\Microsoft\Teams\GPUCache",
            r"%APPDATA%\Microsoft\Teams\blob_storage",
            r"%APPDATA%\Microsoft\Teams\IndexedDB",
            r"%APPDATA%\Microsoft\Teams\Service Worker\CacheStorage",
            r"%APPDATA%\Microsoft\Teams\Service Worker\ScriptCache",
            r"%LOCALAPPDATA%\Microsoft\Teams\Cache",
            r"%LOCALAPPDATA%\Microsoft\Teams\Code Cache",
        ],
        "level": "safe",
        "desc": "Microsoft Teams 客户端全套缓存(可释放 1-5 GB,关闭 Teams 后清理)",
    },
    {
        "id": "skype_cache",
        "name": "Skype 缓存",
        "paths": [
            r"%APPDATA%\Microsoft\Skype for Desktop\Cache",
            r"%APPDATA%\Microsoft\Skype for Desktop\Code Cache",
            r"%APPDATA%\Microsoft\Skype for Desktop\GPUCache",
            r"%LOCALAPPDATA%\Microsoft\Skype for Desktop\Cache",
            r"%LOCALAPPDATA%\Packages\Microsoft.SkypeApp_*\LocalCache",
        ],
        "level": "safe",
        "desc": "Skype 桌面版缓存(关闭 Skype 后清理)",
    },
    # ====== 一-4、新增游戏启动器 ======
    {
        "id": "epic_launcher_cache",
        "name": "Epic Games Launcher 缓存",
        "paths": [
            r"%LOCALAPPDATA%\EpicGamesLauncher\Saved\webcache",
            r"%LOCALAPPDATA%\EpicGamesLauncher\Saved\Logs",
            r"%LOCALAPPDATA%\EpicGamesLauncher\Saved\HTTPCache",
            r"%LOCALAPPDATA%\EpicGamesLauncher\Intermediate",
        ],
        "level": "safe",
        "desc": "Epic Games Launcher 网页缓存与日志",
    },
    {
        "id": "ea_app_cache",
        "name": "EA App / Origin 缓存",
        "paths": [
            r"%LOCALAPPDATA%\Origin\Origin\Cache",
            r"%LOCALAPPDATA%\Origin\Origin\Logs",
            r"%LOCALAPPDATA%\Electronic Arts\EA Desktop\Cache",
            r"%LOCALAPPDATA%\Electronic Arts\EA Desktop\Logs",
        ],
        "level": "safe",
        "desc": "EA App (旧 Origin) 客户端缓存与日志",
    },
    {
        "id": "battlenet_cache",
        "name": "Battle.net 缓存",
        "paths": [
            r"%LOCALAPPDATA%\Battle.net\Cache",
            r"%LOCALAPPDATA%\Battle.net\Logs",
            r"%LOCALAPPDATA%\Battle.net\BrowserCache",
            r"%APPDATA%\Battle.net\Cache",
        ],
        "level": "safe",
        "desc": "暴雪 Battle.net 客户端缓存",
    },
    {
        "id": "ubisoft_cache",
        "name": "Ubisoft Connect 缓存",
        "paths": [
            r"%LOCALAPPDATA%\Ubisoft Game Launcher\cache",
            r"%LOCALAPPDATA%\Ubisoft Game Launcher\logs",
            r"%APPDATA%\Ubisoft Game Launcher\cache",
        ],
        "level": "safe",
        "desc": "Ubisoft Connect (uplay) 客户端缓存",
    },
    # ====== 一-5、新增 IDE ======
    {
        "id": "notepadpp_backup",
        "name": "Notepad++ 备份",
        "paths": [
            r"%APPDATA%\Notepad++\backup",
        ],
        "level": "safe",
        "desc": "Notepad++ 自动备份文件",
    },
    {
        "id": "sublime_cache",
        "name": "Sublime Text 缓存",
        "paths": [
            r"%APPDATA%\Sublime Text\Cache",
            r"%APPDATA%\Sublime Text\Local",
            r"%APPDATA%\Sublime Text\Index",
        ],
        "level": "safe",
        "desc": "Sublime Text 缓存与索引(关闭后清理)",
    },
    {
        "id": "eclipse_cache",
        "name": "Eclipse 缓存",
        "paths": [
            r"%USERPROFILE%\.eclipse",
        ],
        "level": "safe",
        "desc": "Eclipse IDE 工作目录与缓存(谨慎清理,可能影响未保存状态)",
    },
    # ====== 一-6、新增包管理 ======
    {
        "id": "nuget_cache",
        "name": "NuGet 缓存",
        "paths": [
            r"%LOCALAPPDATA%\NuGet\Cache",
            r"%USERPROFILE%\.nuget\packages",
        ],
        "level": "safe",
        "desc": "NuGet 包下载缓存(重装包时会重新下载)",
    },
    {
        "id": "chocolatey_cache",
        "name": "Chocolatey 缓存",
        "paths": [
            r"%LOCALAPPDATA%\Chocolatey\lib-bak",
            r"%TEMP%\chocolatey",
        ],
        "level": "safe",
        "desc": "Chocolatey 包管理 lib-bak 与安装临时",
    },
    {
        "id": "winget_cache",
        "name": "winget 缓存",
        "paths": [
            # 注意:不要把 %LOCALAPPDATA%\Microsoft\WinGet\Packages 放进来。
            # 那是便携包(ffmpeg 等)的**解压安装目录**,不是下载缓存 ——
            # 删掉等于把程序本体删了,而 `winget list` 仍显示已安装(2026-10-29 实测踩坑)。
            r"%LOCALAPPDATA%\Microsoft\WinGet\StateCache",
            r"%LOCALAPPDATA%\Packages\Microsoft.Winget.Source_*\LocalCache",
        ],
        "level": "safe",
        "desc": "winget 索引/源本地缓存(不含已安装程序本体)",
    },

    # ====== 二、谨慎项(默认不勾) ======
    {
        "id": "update_cache",
        "name": "Windows 更新下载缓存",
        "paths": [r"C:\Windows\SoftwareDistribution\Download"],
        "level": "caution",
        "desc": "已下载的 Windows 更新补丁",
    },
    {
        "id": "old_logs",
        "name": "旧日志文件",
        "paths": [
            r"C:\Windows\Logs",
            r"C:\Windows\debug",
            r"C:\Windows\Panther",
            r"C:\Windows\Minidump",
        ],
        "level": "caution",
        "desc": "系统和应用的旧日志、崩溃转储",
    },
    {
        "id": "prefetch",
        "name": "预读取文件 (Prefetch)",
        "paths": [r"C:\Windows\Prefetch"],
        "level": "caution",
        "desc": "程序预读取数据,清空不影响功能但丢加速",
    },
    {
        "id": "installer_temp",
        "name": "Installer 补丁缓存",
        "paths": [r"C:\Windows\Installer\$PatchCache$"],
        "level": "caution",
        "desc": "已安装程序的补丁缓存(占空间大,删了不能卸载旧更新)",
    },
    {
        "id": "live_kernel_reports",
        "name": "Windows 内核转储",
        "paths": [
            r"C:\Windows\LiveKernelReports",
            r"C:\Windows\MEMORY.DMP",
        ],
        "level": "caution",
        "desc": "完整内核转储(MEMORY.DMP 可达 16 GB),删除后无法回溯崩溃",
    },
    {
        "id": "defender_history",
        "name": "Defender 扫描历史",
        "paths": [
            r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Results",
            r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Resources",
        ],
        "level": "caution",
        "desc": "Defender 扫描结果历史(可释放数 GB)",
    },
    {
        "id": "defender_localcopy",
        "name": "Defender 离线扫描本地副本",
        "paths": [r"C:\ProgramData\Microsoft\Windows Defender\LocalCopy"],
        "level": "caution",
        "desc": "Defender 离线扫描时下载的特征库副本",
    },
    {
        "id": "downloaded_installations",
        "name": "下载的安装包缓存",
        "paths": [r"C:\Windows\Downloaded Installations"],
        "level": "caution",
        "desc": "MSI 安装时下载的临时包",
    },
    {
        "id": "system_apps_cache",
        "name": "Win11 系统应用缓存",
        "paths": [
            r"%LOCALAPPDATA%\Packages\Microsoft.WindowsSearch_*\LocalCache",
            r"%LOCALAPPDATA%\Packages\Microsoft.YourPhone_*\LocalCache",
            r"%LOCALAPPDATA%\Packages\microsoft.windowscommunicationsapps_*\LocalCache",
            r"%LOCALAPPDATA%\Packages\Microsoft.WindowsCamera_*\LocalCache",
            r"%LOCALAPPDATA%\Packages\Microsoft.XboxGameOverlay_*\LocalCache",
            r"%LOCALAPPDATA%\Packages\Microsoft.MicrosoftEdge_*\LocalCache",
        ],
        "level": "caution",
        "desc": "Win11 自带应用(搜索/手机连接/邮件/相机)的 LocalCache",
    },
    {
        "id": "office_filecache",
        "name": "Office 文件缓存",
        "paths": [
            r"%LOCALAPPDATA%\Microsoft\Office\16.0\OfficeFileCache",
            r"%LOCALAPPDATA%\Microsoft\Office\15.0\OfficeFileCache",
            r"%LOCALAPPDATA%\Microsoft\Office\16.0\INetCache",
        ],
        "level": "caution",
        "desc": "Office 最近打开文件缓存 / 联机文档缓存",
    },
    {
        "id": "outlook_roamcache",
        "name": "Outlook 漫游缓存",
        "paths": [r"%LOCALAPPDATA%\Microsoft\Outlook\RoamCache"],
        "level": "caution",
        "desc": "新 Outlook 漫游缓存(可释放 1-5 GB)",
    },
    {
        "id": "pip_cache",
        "name": "pip 缓存",
        "paths": [r"%LOCALAPPDATA%\pip\cache"],
        "level": "caution",
        "desc": "Python pip 下载缓存(重装包时还会重新下载)",
    },
    {
        "id": "uv_cache",
        "name": "uv 缓存",
        "paths": [r"%LOCALAPPDATA%\uv\cache"],
        "level": "caution",
        "desc": "Astral uv 包管理器缓存(可释放数 GB)",
    },
    {
        "id": "npm_cache",
        "name": "npm 缓存",
        "paths": [
            r"%LOCALAPPDATA%\npm-cache",
            r"%APPDATA%\npm-cache",
        ],
        "level": "caution",
        "desc": "Node.js npm 全局下载缓存",
    },
    {
        "id": "yarn_cache",
        "name": "Yarn 缓存",
        "paths": [r"%LOCALAPPDATA%\Yarn\Cache"],
        "level": "caution",
        "desc": "Yarn 包管理器缓存",
    },
    {
        "id": "pnpm_store",
        "name": "pnpm 存储",
        "paths": [r"%LOCALAPPDATA%\pnpm-store"],
        "level": "caution",
        "desc": "pnpm 全局存储(内容寻址,可释放数 GB)",
    },
    {
        "id": "cargo_cache",
        "name": "Cargo 缓存",
        "paths": [r"%USERPROFILE%\.cargo\registry\cache"],
        "level": "caution",
        "desc": "Rust cargo 编译缓存(可释放 1-10 GB)",
    },
    {
        "id": "gradle_cache",
        "name": "Gradle 缓存",
        "paths": [
            r"%USERPROFILE%\.gradle\caches\jars-*",
            r"%USERPROFILE%\.gradle\caches\transforms-*",
        ],
        "level": "caution",
        "desc": "Gradle 构建缓存(Android/Java 项目)",
    },
    {
        "id": "jetbrains_cache",
        "name": "JetBrains IDE 缓存",
        "paths": [
            r"%LOCALAPPDATA%\JetBrains\*\caches",
            r"%LOCALAPPDATA%\JetBrains\*\log",
            r"%LOCALAPPDATA%\JetBrains\*\tmp",
        ],
        "level": "caution",
        "desc": "IntelliJ / PyCharm / WebStorm 等 IDE 缓存和日志",
    },
    {
        "id": "adobe_cache",
        "name": "Adobe 缓存",
        "paths": [
            r"%LOCALAPPDATA%\Adobe\Acrobat\DC\Cache",
            r"%LOCALAPPDATA%\Adobe\Acrobat\DC\Cache_x64",
            r"%APPDATA%\Adobe\Common\Media Cache",
            r"%APPDATA%\Adobe\Common\Media Cache Files",
        ],
        "level": "caution",
        "desc": "Acrobat / Reader / Premiere 媒体缓存",
    },
    {
        "id": "onedrive_logs",
        "name": "OneDrive 日志",
        "paths": [r"%LOCALAPPDATA%\Microsoft\OneDrive\logs"],
        "level": "caution",
        "desc": "OneDrive 同步日志(不影响同步功能)",
    },
    # ====== 二-2、新增包管理(caution 级) ======
    {
        "id": "wild_temp_files",
        "name": "野生临时文件",
        "kind": "wild_temp",
        "roots": [
            "%TEMP%",
            r"%LOCALAPPDATA%\Temp",
            r"%APPDATA%\Microsoft\Windows\Recent",
            r"%LOCALAPPDATA%\Microsoft\Windows\INetCache",
            r"%LOCALAPPDATA%\CrashDumps",
            r"%APPDATA%\Microsoft\Teams\Cache",
        ],
        "patterns": ["*.tmp", "*.log", "*.bak", "*.old", "*.temp", "*~"],
        "min_age_days": 7,
        "min_size": 50 * 1024 * 1024,
        "level": "caution",
        "desc": "散落在用户临时目录的 *.tmp/*.log/*.bak/*.old,>7 天或>50MB 才清。可释放大量空间,但部分程序可能依赖旧日志",
    },
    {
        "id": "maven_cache",
        "name": "Maven 缓存",
        "paths": [
            r"%USERPROFILE%\.m2\repository",
        ],
        "level": "caution",
        "desc": "Maven 本地仓库(~/.m2/repository,Java 项目重编译时会重新下载)",
    },
    {
        "id": "composer_cache",
        "name": "PHP Composer 缓存",
        "paths": [
            r"%APPDATA%\Composer\cache",
            r"%LOCALAPPDATA%\Composer\cache",
        ],
        "level": "caution",
        "desc": "PHP Composer 下载缓存",
    },
    {
        "id": "bundler_cache",
        "name": "Ruby Bundler 缓存",
        "paths": [
            r"%USERPROFILE%\.bundle\cache",
        ],
        "level": "caution",
        "desc": "Ruby Bundler vendor cache",
    },
    {
        "id": "sbt_cache",
        "name": "Scala sbt / Ivy2 缓存",
        "paths": [
            r"%USERPROFILE%\.sbt",
            r"%USERPROFILE%\.ivy2\cache",
        ],
        "level": "caution",
        "desc": "Scala sbt 与 Ivy2 依赖缓存",
    },

    # ====== 三、高级项(默认不勾,折叠在「高级」区) ======
    {
        "id": "inf_logs",
        "name": "INF/Setup 日志",
        "paths": [
            r"C:\Windows\INF\setupapi.dev.log",
            r"C:\Windows\INF\setupapi.offline.log",
            r"C:\Windows\inf\setupapi.dev.log",
        ],
        "level": "advanced",
        "desc": "设备安装日志(诊断硬件问题时需要)",
    },
    {
        "id": "bitlog",
        "name": "BITS 传输日志",
        "paths": [r"C:\Windows\System32\bitslogfile.txt"],
        "level": "advanced",
        "desc": "后台智能传输服务日志(可能很大)",
    },
    {
        "id": "winsxs_manifest",
        "name": "WinSxS ManifestCache",
        "paths": [r"C:\Windows\WinSxS\ManifestCache"],
        "level": "advanced",
        "desc": "WinSxS 清单缓存(不要动 WinSxS 主体)",
    },
    {
        "id": "defender_quarantine",
        "name": "Defender 隔离区",
        "paths": [r"C:\ProgramData\Microsoft\Windows Defender\Quarantine\ResourceData"],
        "level": "advanced",
        "desc": "⚠ 病毒隔离样本,删了无法恢复误杀文件",
    },
    {
        "id": "windows_bt",
        "name": "旧升级残留 $WINDOWS.~BT",
        "paths": [r"C:\$WINDOWS.~BT"],
        "level": "advanced",
        "desc": "系统升级后保留的临时文件(可释放 1-5 GB)",
    },
    {
        "id": "sysreset",
        "name": "旧重置备份 $SysReset",
        "paths": [r"C:\$SysReset"],
        "level": "advanced",
        "desc": "系统重置时保留的旧文件",
    },
    {
        "id": "windows_old",
        "name": "旧系统 Windows.old",
        "paths": [r"C:\Windows.old"],
        "level": "advanced",
        "desc": "⚠ 升级前的旧 Windows 目录(删了不能回滚系统)",
    },
    # ====== 三-2、系统级高级操作 ======
    {
        "id": "hibernation_disable",
        "name": "关闭休眠(释放 hiberfil.sys)",
        "kind": "command",
        "command_id": "hibernation_disable",
        "level": "advanced",
        "desc": "⚠ 用 powercfg /h off 关闭休眠,释放 hiberfil.sys(可达内存大小,4-16 GB)。关闭后『快速启动』仍可用,但无法进入真正的休眠状态",
    },
    {
        "id": "vss_shadow_cleanup",
        "name": "清理旧卷影副本",
        "kind": "command",
        "command_id": "vss_shadow_cleanup",
        "level": "advanced",
        "desc": "⚠ 删除 C 盘最旧的卷影副本(系统还原点)。会大幅释放空间,但**会丢失可恢复的系统还原点**",
    },
    # ====== 三-3、组件存储与系统缓存(2026-10-22 实战补充) ======
    {
        "id": "dism_component_cleanup",
        "name": "WinSxS 组件存储清理",
        "kind": "command",
        "command_id": "dism_component_cleanup",
        "level": "advanced",
        "desc": "⚠ 用 DISM /StartComponentCleanup 回收被取代的 Windows 更新组件(约 173 秒,实测 16.5GB→11.3GB)。"
                "已装的更新仍可卸载,只是不再能『卸载更新回退』到被替换的版本",
    },
    {
        "id": "dism_resetbase",
        "name": "WinSxS 彻底回收 (ResetBase)",
        "kind": "command",
        "command_id": "dism_resetbase",
        "level": "advanced",
        "desc": "⚠⚠ 在组件清理基础上进一步删除所有旧版本组件(约 37 秒,额外释放 1-4 GB)。"
                "**不可逆:此后已安装的 Windows 更新无法再卸载回滚**",
    },
    {
        "id": "cleanmgr_sagerun",
        "name": "Windows 磁盘清理 (系统自带)",
        "kind": "command",
        "command_id": "cleanmgr_sagerun",
        "level": "advanced",
        "desc": "调用系统自带磁盘清理,清掉 Windows 升级残留、错误报告、缩略图等(带 180 秒超时保护)",
    },
    {
        "id": "font_cache",
        "name": "系统字体缓存",
        "paths": [r"C:\Windows\ServiceProfiles\LocalService\AppData\Local\FontCache"],
        "level": "advanced",
        "desc": "字体缓存文件(直接删文件,**不停 FontCache 服务**——停该服务会阻塞挂起,2026-10-22 踩过)",
    },
    {
        "id": "delivery_optimization_cache",
        "name": "传递优化 (Delivery Optimization) 缓存",
        "paths": [r"C:\Windows\SoftwareDistribution\DeliveryOptimization"],
        "level": "advanced",
        "desc": "Windows 更新分发用的传递优化缓存(直接删文件,不停 DoSvc 服务)",
    },
    {
        "id": "windows_update_cache",
        "name": "Windows 更新下载缓存",
        "paths": [r"C:\Windows\SoftwareDistribution\Download"],
        "level": "advanced",
        "desc": "已下载但未安装的更新包。删除后 Windows Update 会重新下载",
    },
]

# 把 spec dict 列表转为 CleanTarget dataclass 列表;模块加载时即校验。
# 任何缺字段、非法 kind/level、未授权 command_id 都会立即 raise。
#
# 本机档案(2026-10-22 起):machine_profile.py 里的 MACHINE_TARGETS 会被合并进来,
# 构成第 4 档「本机专属」。通用内置项与本机项共用同一张表、同一条执行链路。
_ALL_SPECS = list(_CLEAN_TARGET_SPECS) + list(_mp.machine_target_specs())
CLEAN_TARGETS = [CleanTarget(**spec) for spec in _ALL_SPECS]
assert all_targets_valid(CLEAN_TARGETS), "CLEAN_TARGETS 校验失败"

# 便于 UI / CLI 区分「本机专属」项
MACHINE_TARGET_IDS = {t.id for t in CLEAN_TARGETS if t.get("source") == "machine"}

PROTECTED_NAMES = {
    "desktop.ini", "thumbs.db", "pagefile.sys", "hiberfil.sys",
    "swapfile.sys", "config.sys", "io.sys", "msdos.sys",
}

# ====================== 清理白名单 ======================
# 用户可配置:扩展名 + 路径前缀,清理时会跳过这些。
# 保存在 %APPDATA%\GreenCleaner\whitelist.json
# 兼容旧路径 %APPDATA%\C_Cleaner\whitelist.json(仅当新路径不存在时迁移一次)。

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

# 内置默认白名单(用户可编辑)
DEFAULT_WHITELIST = {
    "extensions": [".env", ".gitignore", ".htaccess", "id_rsa", "id_dsa"],
    "path_prefixes": [],
}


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
        # 路径遍历:反斜杠写法在 POSIX 上不是分隔符,必须先统一再拆段
        # (否则 "..\\windows\\system32" 会被当成普通相对路径放行)
        if ".." in s.replace("\\", "/").split("/"):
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
    # 3) 路径前缀匹配(用户自定义)—— 必须带分隔符边界,
    #    否则 C:/a/b 会误匹配 C:/a/bc(标准 §2.3.5)
    path_lower = path.lower().replace("\\", "/")
    for prefix in (wl or {}).get("path_prefixes", []):
        pref = prefix.lower().replace("\\", "/").rstrip("/")
        if not pref:
            continue
        if path_lower == pref or path_lower.startswith(pref + "/"):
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
    已核对垃圾」仍然能删。判定链上任何异常一律按受保护返回(fail-closed)。
    """
    if not path:
        return False
    try:
        if _mp.is_allowlisted(path):
            return False
        return _mp.is_protected(path)
    except Exception as e:
        _logger.warning("目标级保护判定异常,按受保护处理 path=%s: %s", path, e)
        return True


def locked_app_hint(path: str) -> str:
    """猜测是哪个程序锁住了该路径(用于提示用户关闭后重跑)。"""
    return _mp.locked_app_hint(path)


# ====================== 盘符处理 ======================
# 垃圾清理页支持选择任意磁盘。这里集中处理「把写死的系统盘路径重映射到目标盘」。

_SYSTEM_DRIVE = (os.environ.get("SystemDrive", "C:") or "C:").rstrip(":\\").upper()[:1] or "C"


def normalize_drive(drive: str) -> str:
    """把 'd' / 'D:' / 'D:\\' 统一成 'D'。非法输入回落到系统盘。"""
    if not drive:
        return _SYSTEM_DRIVE
    ch = str(drive).strip().strip(":\\").upper()[:1]
    if not ch or not ("A" <= ch <= "Z"):
        return _SYSTEM_DRIVE
    return ch


# ====================== 统一删除入口 ======================
# 背景:界面承诺「删除默认移入回收站,可恢复」,但早期引擎用的是
# Path.unlink() / shutil.rmtree() —— 那是永久删除,承诺与行为不一致。
# 现在全仓库只有这一个删除入口:
#
#   delete_one(path, *, policy, ctx)   /   delete_many(paths, *, policy, ctx)
#
#   * 默认 DeletePolicy.RECYCLE → SHFileOperationW + FOF_ALLOWUNDO,进回收站
#   * DeletePolicy.PURGE → 只有用户在当前会话显式选择才会永久删除
#   * 保护名单(PROTECTED_NAMES / 本机保护前缀 / 用户白名单)在入口内强制校验,
#     不提供 force / 空 whitelist 之类的绕过口子
#   * 盘符根 / 网络共享根 / 系统关键目录一律拒绝
#   * 保护判定抛异常 → 按受保护处理(fail-closed)
#   * 非 Windows 没有系统回收站:记一次告警后按永久删除执行(平台限制)

DELETE_MODE_TRASH = "recycle"
DELETE_MODE_PERMANENT = "purge"
DELETE_MODES = (DELETE_MODE_TRASH, DELETE_MODE_PERMANENT)


class DeletePolicy(str, Enum):
    """删除策略。缺省一律 RECYCLE(回收站),PURGE 需显式传入。"""

    RECYCLE = "recycle"
    PURGE = "purge"


# 命中保护名单的拒绝原因:调用方据此归类为「跳过(受保护)」而不是「失败」
_PROTECT_SKIP_REASONS = frozenset({
    "系统保护文件名", "本机保护前缀", "白名单", "保护判定失败(保守)",
    "盘符根目录", "盘符相对路径", "网络共享根目录", "系统关键目录",
})

# 会话内删除策略:每次启动都从回收站开始,永久删除不跨会话记忆
# (标准 §1.2.2:不得记忆为持久默认值)。
_DELETE_MODE = DELETE_MODE_TRASH
_TRASH_WARNED = False
_WHITELIST_CACHE = {"whitelist": None, "sig": None}

# 系统关键目录:等于这些目录、或位于其子树下的路径一律拒绝删除
_SYSTEM_DIR_NAMES = ("windows", "windows/system32", "windows/syswow64",
                     "program files", "program files (x86)", "programdata")
# 子树整体禁删的目录(Windows/Temp、Prefetch 等真垃圾不在禁列)
_SYSTEM_SUBTREE_NAMES = ("windows/system32", "windows/syswow64",
                         "program files", "program files (x86)", "programdata")

# 系统目录内**允许清理**的既有目标(精确放行,防止整子树封死导致功能回归)
_SYSTEM_CLEANUP_ALLOW = (
    r"%SystemDrive%\Windows\System32\DriverStore\Temp",        # dx_shader (SAFE)
    r"%SystemDrive%\Windows\System32\bitslogfile.txt",           # bitlog
    r"%SystemDrive%\Windows\System32\LogFiles\WMI\RtBackup",
    r"%PROGRAMDATA%\Microsoft\Windows\WER",                      # wer_reports (SAFE)
    r"%PROGRAMDATA%\Microsoft\Windows Defender\Scans\History",   # defender_history
    r"%PROGRAMDATA%\Microsoft\Windows Defender\LocalCopy",        # defender_localcopy
    r"%PROGRAMDATA%\Microsoft\Windows Defender\Quarantine",       # defender_quarantine
)


@dataclass
class DeleteResult:
    """单条删除结果(标准 §1.1)。

    method: recycle(移入回收站) / purge(永久删除) / skipped(未执行) /
            blocked(被保护或硬规则拒绝)
    freed:  仅 PURGE 成功且回读确认后填实际字节
    recycled: RECYCLE 成功时移入回收站的字节数(不计入「释放空间」)
    """

    path: str
    ok: bool
    method: str
    freed: int = 0
    recycled: int = 0
    removed: int = 0
    skipped: int = 0
    errors: int = 0
    reason: str = ""

    def as_dict(self) -> dict:
        """兼容旧调用方的 dict 视图(delete_path / delete_paths 用)。"""
        return {
            "ok": self.ok, "method": self.method, "mode": self.method,
            "removed": self.removed, "freed": self.freed,
            "recycled": self.recycled, "skipped": self.skipped,
            "errors": self.errors, "reason": self.reason,
        }


@dataclass
class DeleteContext:
    """删除上下文(标准 §1.1):白名单/档案/盘符/演练/日志回调。

    whitelist 只是**追加**保护项:入口内部始终再并上用户实际配置的白名单,
    因此传 {} 或 None 都不可能削弱保护。
    """

    whitelist: dict = None
    profile: object = None
    drive: str = None
    dry_run: bool = False
    log: object = None


def trash_supported() -> bool:
    """当前平台是否有系统回收站(仅 Windows 提供)。"""
    return sys.platform == "win32"


def _note_trash_unavailable() -> None:
    """非 Windows 平台没有回收站:只告警一次,避免刷日志。"""
    global _TRASH_WARNED
    if not _TRASH_WARNED:
        _TRASH_WARNED = True
        _logger.warning(
            "当前平台(%s)没有系统回收站,删除将直接永久删除", sys.platform,
        )


def get_delete_mode() -> str:
    """当前会话的删除策略。每次启动都是回收站,不继承上次的永久删除。"""
    return _DELETE_MODE


def set_delete_mode(mode: str) -> str:
    """切换**当前会话**的删除策略。

    按标准 §1.2.2,永久删除不得成为持久默认值:这里只改内存,
    不写配置文件 —— 下次启动仍从回收站开始,用户必须重新显式选择。
    """
    global _DELETE_MODE
    value = str(mode or "").strip().lower()
    if value not in DELETE_MODES:
        raise ValueError(f"未知删除策略: {mode!r}(可选 {list(DELETE_MODES)})")
    _DELETE_MODE = value
    if value == DELETE_MODE_PERMANENT:
        _logger.warning("删除策略切换为永久删除(仅本次会话有效,重启后回到回收站)")
    else:
        _logger.info("删除策略切换为移入回收站")
    return value


def delete_action_text(mode: str = None) -> str:
    """给界面用的删除动作文案,必须与真实行为一致。"""
    value = str(mode or get_delete_mode()).strip().lower()
    if value == DELETE_MODE_PERMANENT:
        return "永久删除（不可恢复）"
    return "移入回收站（可恢复）" if trash_supported() else "永久删除（当前平台无回收站）"


def _cached_whitelist() -> dict:
    """带指纹缓存的白名单读取(入口要对每个文件校验一次)。"""
    try:
        stat = _WHITELIST_FILE.stat()
        sig = (stat.st_mtime_ns, stat.st_size)
    except OSError:
        sig = None
    if _WHITELIST_CACHE["whitelist"] is not None and _WHITELIST_CACHE["sig"] == sig:
        return _WHITELIST_CACHE["whitelist"]
    wl = load_whitelist()
    _WHITELIST_CACHE["whitelist"] = wl
    _WHITELIST_CACHE["sig"] = sig
    return wl


def _entry_whitelist(extra: dict = None) -> dict:
    """入口内实际使用的白名单 = 用户配置 ∪ 调用方追加项。

    只做并集,不做替换 —— 传空 dict 无法把保护项「洗掉」。
    """
    base = _cached_whitelist() or {}
    if not extra:
        return base
    merged = {
        "extensions": list(base.get("extensions", [])),
        "path_prefixes": list(base.get("path_prefixes", [])),
    }
    for key in ("extensions", "path_prefixes"):
        for item in (extra or {}).get(key, []) or []:
            if item not in merged[key]:
                merged[key].append(item)
    return merged


# 变量在非 Windows(CI)上解析不出来时的兜底取值,只为让规则可被静态校验;
# Windows 上走真实环境变量,结果一致。
_FALLBACK_VARS = {
    "SYSTEMDRIVE": "C:",
    "PROGRAMDATA": r"C:\ProgramData",
    "PROGRAMFILES": r"C:\Program Files",
    "PROGRAMFILES(X86)": r"C:\Program Files (x86)",
    "APPDATA": r"C:\Users\Default\AppData\Roaming",
    "LOCALAPPDATA": r"C:\Users\Default\AppData\Local",
    "USERPROFILE": r"C:\Users\Default",
}


def _long_path(path: str) -> str:
    """Windows 上把 8.3 短名(PROGRA~1)解析成长名;失败原样返回。

    只在路径里出现 `~` 时才调用,避免给普通路径增加 syscall 开销。
    """
    if sys.platform != "win32" or "~" not in path:
        return path
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetLongPathNameW(path, buf, 32768)
        if n and 0 < n <= 32768:
            return buf.value
    except Exception:
        pass
    return path


# 设备/长路径前缀:Win32 打开文件时会忽略它们,判定前必须剥掉
#    \\?\  长路径   \\.\  设备命名空间   //?/  //./  正斜杠写法   \\?\UNC\
_DEVICE_PREFIXES = ("\\\\?\\", "\\\\.\\", "//?/", "//./")


def _strip_device_prefix(path: str) -> str:
    r"""剥掉 `\\?\`、`\\.\`、`//?/`、`//./` 以及 `\\?\UNC\` 前缀。"""
    s = path
    for prefix in _DEVICE_PREFIXES:
        if s.startswith(prefix):
            s = s[len(prefix):]
            break
    if s[:4].upper() in ("UNC\\", "UNC/"):
        s = "\\\\" + s[4:]      # UNC 设备写法还原成 \\server\share
    return s


def _strip_component_pads(path: str) -> str:
    r"""去掉每一段末尾的空格与点。

    Win32 解析路径时会丢弃分量尾部的空格/点,所以
    `C:\Windows\System32 \x.dll` 与 `C:\Windows\System32.\x.dll`
    实际都落在 System32 里 —— 不先归一化就能绕过系统目录拒绝。
    `.` / `..` 段本身由点组成,必须原样保留给 normpath 处理。
    """
    return "/".join(
        seg if seg in ("", ".", "..") else seg.rstrip(" .")
        for seg in path.split("/")
    )


def _norm_key(path: str) -> str:
    r"""删除入口的路径规范化(标准 §1.3 步骤 1)。

    顺序:剥设备/长路径前缀 → 统一斜杠 → 逐段去尾随空格与点
    → normpath(吃掉 `.` / `..` / 混用斜杠)→ normcase(统一大小写)。
    只做字符串层面的斜杠替换是**不够**的:
    `C:/Windows/../Windows/System32/x.dll`、`\\?\C:\Windows\System32\x.dll`、
    `C:\Windows\System32 \x.dll` 在 Win32 层都会落到真实 System32,
    不做归一化就能绕过系统目录拒绝。
    """
    s = _strip_device_prefix(str(path or "").strip())
    slashed = _strip_component_pads(_long_path(s).replace("\\", "/"))
    if re.match(r"^[A-Za-z]:", slashed) or slashed.startswith("//"):
        s = ntpath.normcase(ntpath.normpath(slashed))
    else:
        s = os.path.normcase(os.path.normpath(slashed))
    is_unc = s.replace("\\", "/").startswith("//")
    s = re.sub(r"/+", "/", s.replace("\\", "/"))
    if is_unc and not s.startswith("//"):
        s = "/" + s
    if len(s) > 1:
        s = s.rstrip("/")
    return s.lower()


def _system_dir_keys() -> tuple:
    """系统关键目录的规范化键(含 %SystemDrive% / %ProgramFiles% 展开值)。"""
    keys = set()
    drives = {str(_SYSTEM_DRIVE).lower()[:1], "c"}
    for raw in (r"%SystemDrive%", r"%PROGRAMFILES%", r"%PROGRAMDATA%"):
        expanded = _norm_key(_mp.expand(raw))
        m = re.match(r"^([a-z]):", expanded) if "%" not in expanded else None
        if m:
            drives.add(m.group(1))
    for drive in drives:
        for name in _SYSTEM_DIR_NAMES:
            keys.add(f"{drive}:/{name}")
    return tuple(sorted(keys))


def _expand_with_fallback(raw: str) -> str:
    """展开 %VAR%:优先真实环境变量,缺失时用 Windows 默认位置兜底。"""
    def _sub(match):
        name = match.group(1).upper()
        return os.environ.get(name) or _FALLBACK_VARS.get(name, match.group(0))
    return os.path.normpath(re.sub(r"%([^%]+)%", _sub, str(raw or "")))


def _system_cleanup_allow_keys() -> tuple:
    r"""系统目录下**合法**的清理目标(既有清理项),不进硬拒绝。

    标准 §1.3 只要求拒绝 `C:\Windows`、`System32`、`Program Files`;
    把整棵 System32 / ProgramData 封死会让 dx_shader(SAFE)、wer_reports(SAFE)、
    defender_*、bitlog 这些本来就该清理的目标永久 0 删除 —— 这是功能回归。
    这里显式列出精确目标,其余 System32 / ProgramData 子树仍然拒绝。
    """
    keys = []
    for raw in _SYSTEM_CLEANUP_ALLOW:
        expanded = _norm_key(_expand_with_fallback(raw))
        if "%" not in expanded:
            keys.append(expanded)
    return tuple(keys)


def _is_system_cleanup_target(key: str) -> bool:
    """key 是否就是某个合法清理目标(含其子项)。"""
    for allow in _system_cleanup_allow_keys():
        if key == allow or key.startswith(allow + "/"):
            return True
    return False


def _hard_block_reason(path: str) -> str:
    """空路径 / 盘符根 / 网络共享根 / 系统关键目录 → 拒绝(标准 §1.3 步骤 2)。"""
    key = _norm_key(path)
    if not key:
        return "空路径"
    if re.fullmatch(r"[a-z]:", key):
        return "盘符根目录"
    if re.match(r"^[a-z]:(?![\\/])", key):
        # 盘符相对路径:`C:Windows\System32\x.dll` 不写反斜杠时
        # Win32 会按「C 盘当前目录」解析,归一化后仍不是绝对路径,
        # 无法可靠还原目标 —— 直接拒绝(标准允许「拒绝或解析后判定」)。
        return "盘符相对路径"
    if re.fullmatch(r"//[^/]+/[^/]+", key):
        return "网络共享根目录"
    keys = _system_dir_keys()
    if key in keys:
        return "系统关键目录"
    if _is_system_cleanup_target(key):
        return ""
    for dir_key in keys:
        name = dir_key.split(":/", 1)[-1]
        if name in _SYSTEM_SUBTREE_NAMES and key.startswith(dir_key + "/"):
            return "系统关键目录"
    return ""


def delete_block_reason(path: str, whitelist: dict = None) -> str:
    """统一删除入口的保护校验:返回拒绝原因,空串表示允许删除。

    这一层是**强制**的:即使调用方已经自己筛过一遍,入口也会再校验一次,
    保证保护名单不可绕过。任何一步抛异常都按「受保护」返回(fail-closed)。
    """
    try:
        if not path:
            return "空路径"
        hard = _hard_block_reason(path)
        if hard:
            return hard
        p = Path(path)
        if p.name.lower() in PROTECTED_NAMES:
            return "系统保护文件名"
        if is_protected_path(str(p)):
            return "本机保护前缀"
        wl = _entry_whitelist(whitelist)
        if is_whitelisted(str(p), wl or {}):
            return "白名单"
        return ""
    except Exception as e:
        _logger.warning("保护判定异常,按受保护处理 path=%s: %s", path, e)
        return "保护判定失败(保守)"


def _resolve_policy(policy=None) -> str:
    """把 DeletePolicy / 字符串 / None 统一成值字符串,非法值按回收站处理。"""
    if isinstance(policy, DeletePolicy):
        return policy.value
    value = str(policy or get_delete_mode()).strip().lower()
    if value not in DELETE_MODES:
        _logger.warning("未知删除策略 %r,按回收站处理", policy)
        return DELETE_MODE_TRASH
    return value
