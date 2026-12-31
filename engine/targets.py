"""
engine.targets —— 清理项数据模型、删除策略、命令白名单与清理项总表(零 tkinter 依赖)
================================================================================

搬迁自 cleaner.py 的:数据模型段(Level/Kind/DeletePolicy/CleanTarget/
AllowedCommand/校验)、清理项配置段(_CLEAN_TARGET_SPECS ~ PROTECTED_NAMES),
以及 `_SYSTEM_DRIVE`。

公开符号:Level / Kind / DeletePolicy / CleanTarget / all_targets_valid /
check_target_registry / AllowedCommand / build_allowed_command /
CLEAN_TARGETS / MACHINE_TARGET_IDS / PROTECTED_NAMES / DELETE_POLICY / _SYSTEM_DRIVE
"""

from engine.profile import _mp

# ====================== CLEAN_TARGETS 数据模型 ======================

# 质量改进:把清理项从 dict 列表改为 dataclass + 枚举,

# 启动时 assert all_targets_valid(),任何缺字段/非法 kind/level 立即崩。



from dataclasses import dataclass, field

from enum import Enum

import os

from pathlib import Path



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


class DeletePolicy(str, Enum):
    """删除策略 —— 决定删下去的东西进回收站还是永久消失。

    审查报告 P0-1:界面写着「删除默认移入回收站,可恢复」,而垃圾清理主链路
    实际是 Path.unlink() 永久删除。把策略提成显式参数后,UI 文案由它派生,
    两端不再可能说两套话。
    """
    RECYCLE = "recycle"   # 走 Windows 回收站,可恢复(默认)
    PURGE = "purge"       # 永久删除,不可恢复


DELETE_POLICY_DEFAULT = DeletePolicy.RECYCLE


DELETE_POLICY_HINT = {
    DeletePolicy.RECYCLE: "删除默认移入回收站,可恢复",
    DeletePolicy.PURGE: "删除为永久删除,不可恢复",
}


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

assert all_targets_valid(CLEAN_TARGETS), "CLEAN_TARGETS 校验失败"



# 便于 UI / CLI 区分「本机专属」项

MACHINE_TARGET_IDS = {t.id for t in CLEAN_TARGETS if t.get("source") == "machine"}



PROTECTED_NAMES = {
    "desktop.ini", "thumbs.db", "pagefile.sys", "hiberfil.sys",
    "swapfile.sys", "config.sys", "io.sys", "msdos.sys",
}




# 系统盘符:原 cleaner.py 里它与「盘符处理」段同处一处,拆分后归到 targets.py,

# 供 winapi/fs_ops/scanner/cli 共同引用(cleaner.py 用 from engine import _SYSTEM_DRIVE 取得同名对象)。

_SYSTEM_DRIVE = (os.environ.get("SystemDrive", "C:") or "C:").rstrip(":\\").upper()[:1] or "C"
