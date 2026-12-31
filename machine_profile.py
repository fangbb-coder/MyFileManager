"""本机档案 —— 把「文件管理大师 V1.0」定制成这台电脑专用的清理器。

本模块是 2026-10-22 那次 C 盘实战(5.6 GB → 64.5 GB,净释放 58.9 GB)的产物。
当时手工扫描 + 脚本清理踩到的坑,全部固化成下面的规则。

三条设计原则(都是实战里真踩过的):

1. **保护必须是「路径前缀级」,不是「文件名级」**
   本机有大量「目录名像缓存、实际是数据」的东西:
   Trae 的 AI 对话库(database.db 2.7 GB)、剪映素材库(SupplysStore 1.1 GB)、
   WPS 自动备份(office6)、企业云盘同步文件(WPSDrive 10.4 GB)、有道云笔记。
   只按扩展名/文件名保护,这些会被当垃圾删掉。

2. **保护检查必须落在正确的粒度上**
   实战里把 `Downloads` 整目录列入保护名单(为了保住用户下载的文件),
   结果同一份清单里"Downloads 下的三个安装包"也被保护规则挡掉,
   报告显示 0 释放 —— 看起来像删过,实际一个没删。
   → 修法:精确豁免清单 `DELETE_ALLOWLIST` 优先级高于前缀保护,
     并且新增「目标级」保护判断(整项跳过),而不是只做文件级过滤。

3. **占用文件不硬删**
   微信/Chrome 正在运行时,缓存目录里的文件被锁,删不掉是正常的。
   正确做法是跳过 + 报告 + 提示"关闭 XX 后重跑",而不是反复重试或报错。

本档案是**数据驱动**的:路径、规则都在下面的常量里,改完直接生效,
不需要动 cleaner.py 的引擎代码。
"""

from __future__ import annotations

import os
import platform
import re
from functools import lru_cache
from pathlib import Path

# ====================== 档案元信息 ======================

PROFILE_VERSION = "1.0"
PROFILE_BUILT = "2026-10-22"
PROFILE_NOTE = (
    "按 2026-10-22 本机实测定制:C 盘 200GB,当时仅剩 5.6GB 可用(97.2% 已用),"
    "净释放 58.9GB。规则来自实测,不是猜的。"
)

# 探测本机已装应用(用于判断档案是否匹配当前机器)
# (应用名, 基准环境变量, 相对路径)
KNOWN_APP_MARKERS = {
    "wps":             ("%APPDATA%",      "kingsoft"),
    "wechat":          ("%APPDATA%",      "Tencent\\xwechat"),
    "baidu_netdisk":   ("%APPDATA%",      "baidu\\BaiduNetdisk"),
    "doubao":          ("%LOCALAPPDATA%", "Doubao"),
    "ima_copilot":     ("%LOCALAPPDATA%", "ima.copilot"),
    "wechat_devtools": ("%LOCALAPPDATA%", "微信开发者工具"),
    "trae_cn":         ("%APPDATA%",      "Trae CN"),
    "jianying":        ("%LOCALAPPDATA%", "JianyingPro"),
    "hermes":          ("%LOCALAPPDATA%", "hermes"),
    "minimax_code":    ("%USERPROFILE%",  ".minimax"),
    "jiuwenswarm":     ("%USERPROFILE%",  ".jiuwenswarm"),
    "wpsdrive":        ("%USERPROFILE%",  "WPSDrive"),
}


def detect_machine() -> dict:
    """探测当前机器,返回指纹信息。

    用途:判断本档案是否适用于当前电脑(换机后要重新生成)。
    匹配数 < 3 视为「可能不是这台机器」,提示用户重新生成档案。
    """
    detected = []
    for name, (base, rel) in KNOWN_APP_MARKERS.items():
        try:
            if os.path.exists(os.path.join(os.path.expandvars(base), rel)):
                detected.append(name)
        except (OSError, ValueError):
            continue
    return {
        "hostname": platform.node(),
        "username": os.environ.get("USERNAME", ""),
        "userprofile": os.environ.get("USERPROFILE", str(Path.home())),
        "platform": platform.platform(),
        "detected_apps": detected,
        "matched": len(detected) >= 3,   # 命中 3 个以上才算同一台机器
        "profile_version": PROFILE_VERSION,
        "built": PROFILE_BUILT,
    }


# ====================== 保护名单(路径前缀级) ======================
# 这些路径下的东西**一律不动**。用 %VAR% 占位,跨用户/跨机器自动展开。
#
# 判断依据是「这里的东西删了会不可恢复」,而不是「这里看起来像缓存」。

PROTECT_PREFIXES = [
    # —— 用户文档与工作数据 ——
    r"%USERPROFILE%\Documents",
    r"%USERPROFILE%\Desktop",
    r"%USERPROFILE%\WPSDrive",              # 企业云盘同步文件(10.4 GB)
    r"%USERPROFILE%\Yinxiang Biji",         # 有道云笔记(3.7 GB)
    r"%USERPROFILE%\WPS Cloud Files",

    # —— 正在运行的 agent 运行时与配置(删了当前会话就废) ——
    r"%USERPROFILE%\.minimax",
    r"%USERPROFILE%\.mavis",
    r"%USERPROFILE%\.codex",
    r"%USERPROFILE%\.trae-cn",
    r"%USERPROFILE%\.continue",
    r"%USERPROFILE%\.workbuddy-ai",
    r"%LOCALAPPDATA%\hermes",               # 在用的 hermes-agent 运行时
    r"%LOCALAPPDATA%\MiniMax",

    # —— 看着像缓存、实际是数据 ——
    r"%ROAMING%\Trae CN\ModularData",       # AI 对话历史 database.db(2.7 GB)
    r"%LOCALAPPDATA%\JianyingPro\User Data\SupplysStore",  # 剪映素材库(1.1 GB)
    r"%ROAMING%\kingsoft\office6",          # WPS 配置与文档自动备份
    r"%ROAMING%\Tencent\WeChat\xwechat_files",
    r"%ROAMING%\Tencent\xwechat\db_storage",  # 微信聊天记录

    # —— 已安装的软件本体 ——
    r"%LOCALAPPDATA%\Programs",
    r"%ROAMING%\npm",                       # 全局 npm 包(是已安装的工具,不是缓存)
    r"%ROAMING%\Fagent",
    r"%ROAMING%\clash_win",
    r"%USERPROFILE%\go\bin",                # 编译好的 go 工具

    # —— WinGet 便携版程序本体(2026-10-29 补)——
    # 这里**不是下载缓存**,而是 winget 便携包的解压安装目录。
    # 2026-10-22 那次清理把它当缓存删掉,ffmpeg/ffprobe 随之消失,
    # 而 `winget list` 仍显示 FFmpeg 已安装 —— 软件处于「装着但没有本体」的坏状态。
    # 现在整体保护;要清理 winget 缓存只清 StateCache / LocalCache。
    r"%LOCALAPPDATA%\Microsoft\WinGet\Packages",
]

# ====================== 精确豁免(优先级高于上面的保护) ======================
# 这些路径**位于被保护目录之下**,但确实是垃圾,必须能删。
# 这一栏就是为「保护规则粒度陷阱」准备的。

DELETE_ALLOWLIST = [
    r"%USERPROFILE%\Downloads\WorkBuddy-win32-x64-user-5.6.2.39458645-35219ed6.exe",
    r"%USERPROFILE%\Downloads\WorkBuddy-win32-x64-user-5.6.2.39458645-35219ed6 (1).exe",
    r"%USERPROFILE%\Downloads\BaiduNetdisk_bdfc4_8.5.5.103_semclickid=bd_vid_10605215338210010492_utm_account_SS-bdtg102.exe",
    r"%USERPROFILE%\Downloads\rustdesk-1.4.9-armv7-signed.apk",
    r"%USERPROFILE%\Downloads\rustdesk-1.4.9-x86_64.msi",
    r"%USERPROFILE%\Downloads\ChatGPT Installer (1).exe",
    r"%USERPROFILE%\Downloads\ChatGPT Installer (2).exe",
    r"%USERPROFILE%\Downloads\RemoteDesktopConnection-setup-x64.exe",
]

# ====================== 应用缓存自动发现规则 ======================
# 本机装了 100+ 个 Electron / VSCode 系应用,硬编码每个应用的缓存路径
# 根本维护不动。改成:扫描 %LOCALAPPDATA% / %APPDATA% 下的每个应用目录,
# 自动找出名字命中「缓存目录名」的子目录。
#
# CACHE_DIR_NAMES —— 直接判定为缓存的目录名
CACHE_DIR_NAMES = frozenset({
    "Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache",
    "DawnWebGPUCache", "GrShaderCache", "GraphiteDawnCache", "ShaderCache",
    "blob_storage", "CachedData", "CachedExtensions", "CachedExtensionVSIXs",
    "Crashpad", "component_crx_cache", "optimization_guide_model_store",
    "logs",
})

# CACHE_SUBDIR_NAMES —— 需要下钻一层才命中的(在 Service Worker 之类目录内)
CACHE_SUBDIR_NAMES = frozenset({"CacheStorage", "ScriptCache"})

# DESCEND_NAMES —— 允许下钻的中间层目录名
DESCEND_NAMES = frozenset({
    "User Data", "Default", "Partitions", "WebStorage", "Network",
    "Service Worker", "Component", "Sessions", "Storage",
})

# 扫描时跳过这些「应用根」,它们不是普通应用
SKIP_PROFILE_ROOTS = frozenset({
    "Programs",          # 已安装程序本体
    "Microsoft",         # Windows 组件(Edge 由 CACHE_ROOTS 单独覆盖)
    "Temp",
    "TempState",
})

# ====================== 旧版本残留规则(只保留最新) ======================
# 应用升级后旧版本目录不删,会越攒越多。规则:按「家族名-版本号」分组,
# 每组只留版本号最大的,其余可清。
#
# pattern 必须含命名组 rev(版本号),可选 family(家族名);
# 没有 family 组时,用去掉版本号后的前缀当家族名。

KEEP_NEWEST_RULES = [
    {
        "id": "machine_playwright_old",
        "name": "Playwright 浏览器旧版本",
        "desc": "只保留每个系列最新版浏览器,旧版本(约 3 GB)可安全删除,需要时 playwright 会自动重下",
        "scan_roots": [r"%LOCALAPPDATA%\ms-playwright"],
        "keep_pattern": r"^(?P<family>.+?)-(?P<rev>\d+)$",
    },
    {
        "id": "machine_ima_copilot_old",
        "name": "ima.copilot 旧版 Chromium",
        "desc": "应用升级后残留的旧 Chromium 内核目录(约 0.5 GB),删除后应用会自行下载新版本",
        "scan_roots": [r"%LOCALAPPDATA%\ima.copilot\Application"],
        "keep_pattern": r"^(?P<family>.+?)-(?P<rev>\d+)$",
    },
    {
        "id": "machine_android_studio_old",
        "name": "Android Studio 旧版本缓存",
        "desc": "Local 下按年份存放的 Android Studio 缓存,只保留最新一个",
        "scan_roots": [r"%LOCALAPPDATA%\Google"],
        "keep_pattern": r"^AndroidStudio(?P<rev>[\d.]+)$",
    },
]

# ====================== 占用提示 ======================
# 路径片段 -> 需要关闭的程序名。清理后若有残留,据此提示用户。
LOCKED_APP_HINTS = [
    (r"xwechat", "微信 (Weixin / WeChatAppEx)"),
    (r"Tencent\\WeChat", "微信 (Weixin / WeChatAppEx)"),
    (r"Google\\Chrome", "Chrome"),
    (r"Microsoft\\Edge", "Edge"),
    (r"Roaming\\Code", "VS Code"),
    (r"Roaming\\Trae", "Trae"),
    (r"Roaming\\Cursor", "Cursor"),
    (r"Roaming\\ZCode", "ZCode"),
    (r"Doubao", "豆包"),
    (r"JianyingPro", "剪映"),
    (r"Zoom", "Zoom"),
    (r"Kingsoft", "WPS"),
    (r"kingsoft", "WPS"),
    (r"BaiduNetdisk", "百度网盘"),
    (r"微信开发者工具", "微信开发者工具"),
]

# ====================== 本机专属清理目标 ======================
# 格式与 cleaner.py 的 _CLEAN_TARGET_SPECS 一致。
# level="local" 是新增的第 4 档:本机专属,默认勾选。
#
# desc 里写清楚「删了会发生什么」——这是本次实战最大的收获:
# 用户看到「WPS 下载池(10 GB,删后 WPS 下次启动会重新下载)」才敢勾。

MACHINE_TARGETS = [
    # ——— 本机实测的大头 ———
    {
        "id": "machine_wps_addon_pool",
        "name": "WPS 组件下载池",
        "paths": [
            r"%ROAMING%\kingsoft\wps_international\addons\pool",
        ],
        "level": "local",
        "desc": "WPS 下载过的组件安装包(约 10 GB,本机最大单项)。删除后 WPS 下次启动会按需重新下载",
    },
    {
        "id": "machine_wps_addon_data",
        "name": "WPS 插件本体",
        "paths": [
            r"%ROAMING%\kingsoft\wps_international\addons\data",
        ],
        "level": "caution",
        "desc": "已下载的 WPS 插件本体(约 3.5 GB)。删除后插件失效,WPS 会重新拉取",
    },
    {
        "id": "machine_tencent_xwechat",
        "name": "微信小程序插件包与运行组件",
        "paths": [
            r"%ROAMING%\Tencent\xwechat\xplugin",
            r"%ROAMING%\Tencent\xwechat\radium",
            r"%ROAMING%\Tencent\WeChat\XPlugin",
        ],
        "level": "local",
        "desc": "微信下载的小程序插件与运行组件(约 2.7 GB),聊天记录不在此处,可安全删除",
    },
    {
        "id": "machine_tencent_xwechat_log",
        "name": "微信客户端日志",
        "paths": [r"%ROAMING%\Tencent\xwechat\log"],
        "level": "local",
        "desc": "微信运行日志(约 0.2 GB)。需先退出微信,否则文件被占用",
    },
    {
        "id": "machine_baidu_netdisk_module",
        "name": "百度网盘下载模块",
        "paths": [r"%ROAMING%\baidu\BaiduNetdisk\module"],
        "level": "caution",
        "desc": "百度网盘按需下载的模块包(约 2.1 GB),删除后网盘会重新下载",
    },
    {
        "id": "machine_doubao_update",
        "name": "豆包客户端更新包与沙箱",
        "paths": [
            r"%LOCALAPPDATA%\Doubao\User Data\update_data",
            r"%LOCALAPPDATA%\Doubao\User Data\sandbox_runtime",
            r"%LOCALAPPDATA%\Doubao\User Data\gecko_cache",
        ],
        "level": "local",
        "desc": "豆包已下载的更新包与沙箱运行时(约 2.2 GB),客户端会自动重新下载",
    },
    {
        "id": "machine_jiuwen_trace",
        "name": "九问追踪日志",
        "paths": [
            r"%USERPROFILE%\.jiuwenswarm\.trace",
            r"%USERPROFILE%\.jiuwenswarm\logs",
            r"%USERPROFILE%\.jiuwenswarm\tmp",
        ],
        "level": "local",
        "desc": "九问 agent 的追踪与日志文件(约 2.9 GB),纯调试数据",
    },
    {
        "id": "machine_zoom_cache",
        "name": "Zoom 临时文件与语音模型",
        "paths": [
            r"%ROAMING%\Zoom\tmp_bin",
            r"%ROAMING%\Zoom\asr",
        ],
        "level": "local",
        "desc": "Zoom 临时二进制与语音识别模型(约 0.75 GB),需先退出 Zoom",
    },
    {
        "id": "machine_teams_cache",
        "name": "Teams 本地缓存",
        "paths": [r"%LOCALAPPDATA%\Packages\MSTeams_8wekyb3d8bbwe\LocalCache"],
        "level": "local",
        "desc": "Teams 客户端本地缓存(约 0.65 GB),需先退出 Teams",
    },
    {
        "id": "machine_office_cache",
        "name": "Office 文档缓存",
        "paths": [r"%LOCALAPPDATA%\Microsoft\Office"],
        "level": "local",
        "desc": "Office 文档与缩略图缓存,下次打开文档会重新生成",
    },
    {
        "id": "machine_rdp_cache",
        "name": "远程桌面位图缓存",
        "paths": [r"%LOCALAPPDATA%\Microsoft\Terminal Server Client"],
        "level": "local",
        "desc": "RDP 客户端的位图缓存(约 0.3 GB)",
    },

    # ——— 开发工具链缓存(本机装了完整开发栈) ———
    {
        "id": "machine_gradle_cache",
        "name": "Gradle 缓存与发行包",
        "paths": [
            r"%USERPROFILE%\.gradle\caches",
            r"%USERPROFILE%\.gradle\.tmp",
            r"%USERPROFILE%\.gradle\wrapper\dists",
        ],
        "level": "local",
        "desc": "Gradle 依赖缓存与下载的发行包(约 2.3 GB),下次构建会重新下载",
    },
    {
        "id": "machine_go_cache",
        "name": "Go 模块与编译缓存",
        "paths": [
            r"%LOCALAPPDATA%\go-build",
            r"%USERPROFILE%\go\pkg\mod",
            r"%USERPROFILE%\go\pkg\cache",
        ],
        "level": "local",
        "desc": "Go 编译缓存与模块下载缓存(约 3 GB),下次构建会重新拉取",
    },
    {
        "id": "machine_npm_cache",
        "name": "npm / pnpm 缓存",
        "paths": [
            r"%LOCALAPPDATA%\npm-cache",
            r"%LOCALAPPDATA%\pnpm-cache",
            r"%LOCALAPPDATA%\pnpm-store",
            r"%LOCALAPPDATA%\node-gyp",
        ],
        "level": "local",
        "desc": "Node 生态的下载缓存(约 1 GB),重新 install 即可",
    },
    {
        "id": "machine_python_cache",
        "name": "Python 包缓存 (pip / uv / poetry)",
        "paths": [
            r"%LOCALAPPDATA%\pip\Cache",
            r"%LOCALAPPDATA%\uv\cache",
            r"%LOCALAPPDATA%\pypoetry\Cache",
        ],
        "level": "local",
        "desc": "pip / uv / poetry 的包下载缓存(约 2.5 GB),重装时自动重下",
    },
    {
        "id": "machine_nuget_cache",
        "name": "NuGet 包缓存",
        "paths": [
            r"%LOCALAPPDATA%\NuGet\v3-cache",
            r"%USERPROFILE%\.nuget\packages",
        ],
        "level": "caution",
        "desc": "NuGet 已下载的包(约 2.6 GB),还原项目时会重新下载",
    },
    {
        "id": "machine_bun_cache",
        "name": "Bun 安装缓存",
        "paths": [r"%USERPROFILE%\.bun\install"],
        "level": "local",
        "desc": "bun 的包安装缓存(约 0.9 GB)",
    },
    # 2026-10-29:「WinGet 下载的安装包」这条已撤下。
    # 原描述「已安装的软件不受影响」是错的 —— %LOCALAPPDATA%\Microsoft\WinGet\Packages
    # 是便携包(ffmpeg 等)的**解压安装目录**,删掉 = 卸掉程序本体。
    # 现已整体加入 PROTECT_PREFIXES;要清 winget 缓存只清 StateCache / LocalCache。
    {
        "id": "machine_runtime_cache",
        "name": "运行时下载缓存 (codex / puppeteer)",
        "paths": [
            r"%USERPROFILE%\.cache\codex-runtimes",
            r"%USERPROFILE%\.cache\puppeteer",
            r"%USERPROFILE%\.cache\chrome-devtools-mcp",
            r"%USERPROFILE%\.chromium-browser-snapshots",
        ],
        "level": "local",
        "desc": "Codex / Puppeteer / devtools 下载的浏览器运行时(约 3 GB),需要时自动重下",
    },
    {
        "id": "machine_electron_builder_cache",
        "name": "Electron 打包缓存",
        "paths": [r"%LOCALAPPDATA%\electron-builder"],
        "level": "local",
        "desc": "electron-builder 缓存的 Electron 二进制(约 0.4 GB)",
    },

    # ——— 旧版本残留(keep_newest 类型) ———
    {
        "id": "machine_playwright_old",
        "name": "Playwright 浏览器旧版本",
        "kind": "keep_newest",
        "scan_roots": [r"%LOCALAPPDATA%\ms-playwright"],
        "keep_pattern": r"^(?P<family>.+?)-(?P<rev>\d+)$",
        "level": "local",
        "desc": "只保留每个系列最新版的浏览器,旧版本(约 3 GB)可删,需要时 playwright 自动重下",
    },
    {
        "id": "machine_ima_copilot_old",
        "name": "ima.copilot 旧版 Chromium",
        "kind": "keep_newest",
        "scan_roots": [r"%LOCALAPPDATA%\ima.copilot\Application"],
        "keep_pattern": r"^(?P<family>.+?)-(?P<rev>\d+)$",
        "level": "local",
        "desc": "应用升级后残留的旧 Chromium 内核(约 0.5 GB),应用会自行下载新版本",
    },
    {
        "id": "machine_android_studio_old",
        "name": "Android Studio 旧版本缓存",
        "kind": "keep_newest",
        "scan_roots": [r"%LOCALAPPDATA%\Google"],
        "keep_pattern": r"^AndroidStudio(?P<rev>[\d.]+)$",
        "level": "local",
        "desc": "Local 下按年份存放的 Android Studio 缓存,只保留最新一个",
    },

    # ——— 应用缓存自动扫描(覆盖 100+ 个 Electron/IDE 应用) ———
    {
        "id": "machine_app_cache_sweep",
        "name": "全部应用缓存 (自动发现)",
        "kind": "app_cache",
        "scan_roots": [r"%LOCALAPPDATA%", r"%APPDATA%"],
        "level": "local",
        "desc": "自动扫描所有已安装应用目录里的 Cache / Code Cache / GPUCache / Service Worker 等缓存。"
                "覆盖 100+ 个 Electron 与 IDE 应用,无需手工维护路径",
    },
    {
        "id": "machine_wechat_devtools_cache",
        "name": "微信开发者工具 小程序编译缓存",
        "kind": "app_cache",
        "scan_roots": [r"%LOCALAPPDATA%\微信开发者工具\User Data"],
        "cache_dir_names": ["WeappCache", "WeappCode", "WeappVendor", "WeappApplication",
                            "WeappPlugin", "WeappForeignPkgs"],
        "level": "local",
        "desc": "小程序编译产物与下载的 SDK(约 1.8 GB),打开项目时会重新生成",
    },
    {
        "id": "machine_download_installers",
        "name": "下载目录里的旧安装包",
        "kind": "wild_temp",
        "roots": [r"%USERPROFILE%\Downloads"],
        "patterns": ["*.exe", "*.msi", "*.apk", "*.msix", "*.msixbundle"],
        "min_age_days": 30,
        "min_size": 20 * 1024 * 1024,
        "level": "caution",
        "desc": "下载目录里超过 30 天且大于 20 MB 的安装包(本机实测约 1.5 GB,"
                "含 WorkBuddy / 百度网盘 / rustdesk)。PDF、图片等个人文件不受影响",
    },
]


# ====================== 路径工具 ======================

# 非标准占位符 → 真实环境变量。Windows 没有 ROAMING 这个变量,
# %APPDATA% 就是你想要的那个 「AppData\Roaming」。
# 不映射的后果(审查报告 P0-2):os.path.expandvars 对未知变量原样返回,
# 于是保护前缀变成字面量 "%roaming%/..."，is_protected() 永远返回 False ——
# 该保护的数据(微信聊天记录 / WPS 自动备份 / Trae AI 对话库)保护边界直接消失。
_PLACEHOLDER_ALIASES = {
    "ROAMING": "APPDATA",
    "LOCALAPPDATA": "LOCALAPPDATA",      # 本身是标准变量,列出来只为可读
    "COMMONAPPDATA": "PROGRAMDATA",
    "LOCAL": "LOCALAPPDATA",
}

_ALIAS_RE = re.compile(r"%(" + "|".join(_PLACEHOLDER_ALIASES) + r")%", re.IGNORECASE)


def _expand_aliases(text: str) -> str:
    """把非标准 %VAR% 换成标准变量名(大小写不敏感),其余原样保留。"""
    def _repl(m):
        name = m.group(1).upper()
        canonical = _PLACEHOLDER_ALIASES.get(name)
        return f"%{canonical}%" if canonical else m.group(0)
    return _ALIAS_RE.sub(_repl, text)


def expand(path: str) -> str:
    """展开 %VAR% 环境变量并规整路径(不要求存在)。

    展开顺序:别名归一化 → expandvars → expanduser → normpath。
    别名归一化放在最前面,所以 %ROAMING% 与 %APPDATA% 得到同一结果。
    """
    p = os.path.expandvars(_expand_aliases(str(path)))
    p = os.path.expanduser(p)
    return os.path.normpath(p)


def validate_profile() -> dict:
    """检查所有规则条目是否都能真正展开。返回残留问题清单(空 = 健康)。

    引擎侧(cleaner.py)在建表时会 assert 这份清单为空 —— 宁可启动即报错,
    也不要保护规则静默失效后删掉用户数据。
    """
    residue = []
    for p in PROTECT_PREFIXES:
        if "%" in expand(p):
            residue.append(("PROTECT_PREFIXES", p))
    for p in DELETE_ALLOWLIST:
        if "%" in expand(p):
            residue.append(("DELETE_ALLOWLIST", p))
    for t in MACHINE_TARGETS:
        for attr in ("paths", "roots", "scan_roots"):
            for p in (t.get(attr) or []):
                if "%" in expand(p):
                    residue.append((f"MACHINE_TARGETS[{t.get('id')}].{attr}", p))
    return {"ok": not residue, "residue": residue}


def _norm(path: str) -> str:
    """统一成小写 + 正斜杠,便于前缀比较。"""
    return os.path.normpath(path).lower().replace("\\", "/")


# 保护前缀 / 豁免清单的展开结果与路径无关,只需算一次。
# 热路径(is_protected / is_whitelisted)对每个文件都会问一次,
# 每次都重新 expandvars 20+ 条是纯粹的浪费。
#
# 缓存要跟着「源列表的当前内容」走,而不是只算一次就永久钉住 ——
# 测试与运行期都可能替换模块级的 PROTECT_PREFIXES / DELETE_ALLOWLIST,
# 只认首次计算会让这些修改静默失效(表现出来就是「豁免不生效」)。
def _source_key(items) -> tuple:
    return tuple(items or ())


@lru_cache(maxsize=8)
def _cached_prefixes(key: tuple) -> tuple:
    return tuple(_norm(expand(p)) for p in key)


@lru_cache(maxsize=8)
def _cached_allowlist(key: tuple) -> tuple:
    return tuple(_norm(expand(p)) for p in key)


def protect_prefixes() -> tuple:
    """展开后的保护前缀(小写正斜杠形式)。"""
    return _cached_prefixes(_source_key(PROTECT_PREFIXES))


def allowlist_paths() -> tuple:
    """展开后的精确豁免路径(小写正斜杠形式)。"""
    return _cached_allowlist(_source_key(DELETE_ALLOWLIST))


def reload_paths_cache() -> None:
    """清空展开缓存(运行期整体换掉规则表时调用;只改内容不需要)。"""
    _cached_prefixes.cache_clear()
    _cached_allowlist.cache_clear()


def is_allowlisted(path: str) -> bool:
    """是否命中精确豁免(允许删除,即使位于保护前缀之下)。"""
    n = _norm(path)
    for a in allowlist_paths():
        if n == a:
            return True
    return False


def is_protected(path: str) -> bool:
    """是否位于保护前缀之下(且未被精确豁免)。

    注意:被保护的是**目录**,所以对目录里的文件同样生效。
    """
    if is_allowlisted(path):
        return False
    n = _norm(path)
    for prefix in protect_prefixes():
        if n == prefix or n.startswith(prefix + "/"):
            return True
    return False


def locked_app_hint(path: str) -> str:
    """猜测是哪个程序锁住了这个路径(用于提示用户关闭后重跑)。"""
    n = path.replace("/", "\\")
    for frag, app in LOCKED_APP_HINTS:
        if frag.lower() in n.lower():
            return app
    return ""


def machine_target_specs() -> list:
    """返回本机专属清理目标的 spec 列表(供 cleaner.py 合并进 CLEAN_TARGETS)。"""
    specs = []
    for spec in MACHINE_TARGETS:
        s = dict(spec)
        s["source"] = "machine"
        specs.append(s)
    return specs
