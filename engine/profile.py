"""
engine.profile —— 本机档案(machine_profile.py)适配层
=====================================================

搬迁自 cleaner.py 的「本机档案(可选依赖)」整段,machine_profile.py 与
cleaner.py 同目录(拆分后引擎包以项目根为父目录),缺失时降级为 _NullProfile。

约定:占位符展开(含 %ROAMING% 这类档案自定义别名)一律由档案侧负责,
引擎只调用 _mp.expand(),不维护第二份映射。
"""
import os

# machine_profile.py 与 cleaner.py 同目录。缺失时降级为「无本机规则」,
# 工具仍能以通用模式运行(不因档案丢失而无法启动)。
try:
    import machine_profile as _mp
except Exception:                                    # pragma: no cover
    _mp = None


class _NullProfile:
    """machine_profile 缺失时的降级替身。"""

    PROFILE_VERSION = "0.0"
    PROFILE_BUILT = "-"
    PROFILE_NOTE = "未找到 machine_profile.py,当前为通用模式"

    @staticmethod
    def detect_machine():
        return {"matched": False, "detected_apps": [], "hostname": "", "username": ""}

    @staticmethod
    def protect_prefixes():
        return []

    @staticmethod
    def allowlist_paths():
        return []

    @staticmethod
    def is_allowlisted(path):
        return False

    @staticmethod
    def is_protected(path):
        return False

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
