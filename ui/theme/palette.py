"""ui.theme.palette —— 配色令牌与主题切换(纯数据,不 import tkinter)

从 cleaner.py 搬迁。`WC` 是历史名字,始终指向当前主题的属性集合:
ThemeManager.switch() 通过 setattr 就地改写 WC 的属性,因此
`from ui.theme.palette import WC` 拿到的是同一个类对象,主题切换后自动生效。

注意:`CURRENT_THEME` 会在切换时被**重新绑定**,调用方必须读模块属性
(`palette.CURRENT_THEME`),不要 `from ... import CURRENT_THEME`。
"""


# ====================== 微信风格配色 ======================

class _LightTheme:
    """浅色主题:Clean Professional(见 DESIGN.md)。

    注意:GREEN 是历史命名,语义上就是主色 Primary(专业蓝)。
    代码中有大量 WC.GREEN 引用,保留名称以避免大规模改动带来的风险。
    """
    BG = "#F5F7FA"            # 应用背景
    CARD = "#FFFFFF"          # 表面
    CARD_ALT = "#FAFBFC"      # 次表面 / 斑马纹
    GREEN = "#2563EB"         # 主色(Primary)
    GREEN_DARK = "#1D4ED8"    # 主色悬停
    GREEN_LIGHT = "#EFF4FF"   # 主色浅底 / 选中
    BLUE = "#2563EB"
    RED = "#DC2626"           # 危险
    RED_DARK = "#B91C1C"
    ORANGE = "#D97706"        # 警告
    SUCCESS = "#16A34A"       # 成功
    TEXT = "#1F2937"
    TEXT2 = "#667085"
    TEXT3 = "#98A2B3"
    BORDER = "#E5E7EB"
    BORDER_LIGHT = "#EEF1F5"
    TAB_BG = "#F2F4F7"
    SEL_BG = "#EFF4FF"
    LOG_BG = "#FFFFFF"
    LOG_FG = "#1F2937"
    ENTRY_BG = "#FFFFFF"
    TREE_HEAD = "#F9FAFB"
    TREE_ODD = "#FFFFFF"
    TREE_EVEN = "#FAFBFC"
    PROGRESS_TROUGH = "#EEF1F5"


class _DarkTheme:
    """深色主题:同一主色体系,降低整体明度。"""
    BG = "#111827"
    CARD = "#1E293B"
    CARD_ALT = "#243247"
    GREEN = "#3B82F6"
    GREEN_DARK = "#2563EB"
    GREEN_LIGHT = "#1E3A5F"
    BLUE = "#3B82F6"
    RED = "#EF4444"
    RED_DARK = "#DC2626"
    ORANGE = "#F59E0B"
    SUCCESS = "#22C55E"
    TEXT = "#E5E7EB"
    TEXT2 = "#9CA3AF"
    TEXT3 = "#6B7280"
    BORDER = "#334155"
    BORDER_LIGHT = "#2A3547"
    TAB_BG = "#243247"
    SEL_BG = "#1E3A5F"
    LOG_BG = "#0F172A"
    LOG_FG = "#CBD5E1"
    ENTRY_BG = "#1E293B"
    TREE_HEAD = "#243247"
    TREE_ODD = "#1E293B"
    TREE_EVEN = "#243247"
    PROGRESS_TROUGH = "#334155"


# 保持 WC 这个名字向后兼容(初始 = 浅色)
class WC:
    BG = _LightTheme.BG
    CARD = _LightTheme.CARD
    CARD_ALT = _LightTheme.CARD_ALT
    GREEN = _LightTheme.GREEN
    GREEN_DARK = _LightTheme.GREEN_DARK
    GREEN_LIGHT = _LightTheme.GREEN_LIGHT
    BLUE = _LightTheme.BLUE
    RED = _LightTheme.RED
    RED_DARK = _LightTheme.RED_DARK
    ORANGE = _LightTheme.ORANGE
    SUCCESS = _LightTheme.SUCCESS
    TEXT = _LightTheme.TEXT
    TEXT2 = _LightTheme.TEXT2
    TEXT3 = _LightTheme.TEXT3
    BORDER = _LightTheme.BORDER
    BORDER_LIGHT = _LightTheme.BORDER_LIGHT
    TAB_BG = _LightTheme.TAB_BG
    SEL_BG = _LightTheme.SEL_BG
    LOG_BG = _LightTheme.LOG_BG
    LOG_FG = _LightTheme.LOG_FG
    ENTRY_BG = _LightTheme.ENTRY_BG
    TREE_HEAD = _LightTheme.TREE_HEAD
    TREE_ODD = _LightTheme.TREE_ODD
    TREE_EVEN = _LightTheme.TREE_EVEN
    PROGRESS_TROUGH = _LightTheme.PROGRESS_TROUGH


# 当前主题(全局,可被 ThemeManager 切换)
CURRENT_THEME = _LightTheme


class ThemeManager:
    """主题切换:维护一组回调,切换时通知所有 widget 重画。"""
    _observers = []

    @classmethod
    def register(cls, fn):
        cls._observers.append(fn)

    @classmethod
    def switch(cls, theme_cls):
        global CURRENT_THEME
        CURRENT_THEME = theme_cls
        # 同步到 WC
        for attr in [a for a in dir(_LightTheme) if not a.startswith("_")]:
            setattr(WC, attr, getattr(theme_cls, attr))
        # 通知所有观察者
        for fn in cls._observers:
            try:
                fn()
            except Exception:
                pass


def apply_theme(theme_cls=None):
    """便捷:切换并广播。"""
    if theme_cls is None:
        theme_cls = _DarkTheme if CURRENT_THEME is _LightTheme else _LightTheme
    ThemeManager.switch(theme_cls)
    return theme_cls
