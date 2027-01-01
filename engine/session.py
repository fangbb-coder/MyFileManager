"""engine.session —— 清理会话装配(零 tkinter 依赖)

prepare_clean_session() 是 GUI 与 CLI 的**唯一**装配入口:选哪些项、
是否放行高级项、要不要还原点、用哪个删除策略,只在这里有一份实现。

从 cleaner.py 搬迁,行为不变(含保守模式拒绝 advanced、非系统盘剔除
command 项、非管理员剔除系统级高级项)。
"""

from dataclasses import dataclass, field

from engine import targets as rules
from engine import winapi
from engine.scanner import _target_is_system_only
from engine.targets import (
    CLEAN_TARGETS, DELETE_MODE_TRASH, DeletePolicy, Level, _SYSTEM_DRIVE,
    _resolve_policy, normalize_drive,
)


# ====================== 统一会话准备(标准 §3) ======================
# 「选哪些项 / 是否放行高级项 / 要不要还原点 / 用哪个删除策略」只能有一段实现:
# GUI(CleanerTab._on_clean)与 CLI(_run_headless_inner / run_cli)都走
# prepare_clean_session(),禁止任一端自建 Cleaner 而漏传白名单。


def _resolve_level(level):
    """把 'safe' / Level.SAFE 统一成 Level;None 或 'all' 返回 None。"""
    if level is None or isinstance(level, Level):
        return level
    text = str(level).strip().lower()
    if not text or text == "all":
        return None
    for item in Level:
        if item.value == text:
            return item
    raise ValueError(f"未知档位: {level}(可选 safe|local|caution|advanced|all)")


@dataclass
class CleanSession:
    """一次清理会话的装配结果(标准 §3.1)。

    ok=False 时 message 给出拒绝/取消原因,调用方**不得**再执行删除;
    targets 只包含真正会执行的项,skipped 逐条说明被剔除的项与原因。
    """

    targets: list = field(default_factory=list)
    skipped: list = field(default_factory=list)     # [{id, name, reason}]
    whitelist: dict = field(default_factory=dict)
    policy: str = DELETE_MODE_TRASH
    needs_restore_point: bool = False
    restore_point_ok: bool = False
    is_admin: bool = False
    advanced: list = field(default_factory=list)
    ok: bool = True
    message: str = ""

    @property
    def ids(self) -> list:
        return [t["id"] for t in self.targets]


def _describe_skipped(skipped: list) -> list:
    """把 {id,name,reason} 汇总成一行行可打印文案(GUI/CLI 共用同一句)。"""
    lines = []
    for reason in dict.fromkeys(item["reason"] for item in skipped):
        group = [item for item in skipped if item["reason"] == reason]
        names = "、".join(item["name"] for item in group[:3])
        more = f" 等 {len(group)} 项" if len(group) > 3 else ""
        lines.append(f"⚠ 已跳过 {len(group)} 项({reason}):{names}{more}")
    return lines


def prepare_clean_session(ids=None, *, level=None, drive=None,
                          policy=DeletePolicy.RECYCLE, allow_advanced=False,
                          ui_confirm=None, confirm_advanced=None,
                          dry_run=False, log=None) -> CleanSession:
    """装配一次清理会话(GUI / CLI 唯一入口)。

    ids:            目标 id 列表;为空时按 level 选
    level:          'safe'/'local'/'caution'/'advanced'/'all'
    drive:          目标磁盘(非系统盘时剔除 command 类系统级操作)
    policy:         DeletePolicy.RECYCLE(默认) / PURGE;必须显式给出
    allow_advanced: 是否允许执行 advanced 档;默认 False
    ui_confirm:     GUI 的「汇总确认」回调,收到 session;返回 False 即取消
    confirm_advanced: GUI 的「逐项强确认」回调,收到 advanced 列表;返回 False 即取消
    dry_run:        True 时只装配、不创建还原点(供 --dry-run 使用)
    """
    say = log or (lambda *_a, **_kw: None)
    session = CleanSession(policy=_resolve_policy(policy))
    session.is_admin = winapi.is_admin()

    try:
        lv = _resolve_level(level)
    except ValueError as exc:
        session.ok = False
        session.message = str(exc)
        return session

    want = {str(x).strip() for x in (ids or []) if str(x).strip()}
    targets = list(CLEAN_TARGETS)
    if want:
        targets = [t for t in targets if t["id"] in want]
    elif lv is not None:
        targets = [t for t in targets if t["level"] == lv]

    if not targets:
        session.ok = False
        session.message = "没有匹配到任何清理项"
        return session

    # 1) 白名单:整个会话只读一次,Cleaner 必须拿到同一个 dict
    session.whitelist = rules.load_whitelist()
    ext_n = len(session.whitelist.get("extensions") or [])
    pre_n = len(session.whitelist.get("path_prefixes") or [])
    if ext_n or pre_n:
        say(f"[白名单] 已启用:{ext_n} 个扩展名,{pre_n} 个路径前缀")
    else:
        say("[白名单] 0 条(默认扩展名已启用)")

    # 2) 目标级筛选:非系统盘的 command 项、保守模式、非管理员的系统级高级项
    target_drive = normalize_drive(drive) if drive else None
    kept = []
    for t in targets:
        reason = ""
        if target_drive and target_drive != _SYSTEM_DRIVE and _target_is_system_only(t):
            reason = f"系统级操作仅对 {_SYSTEM_DRIVE} 盘生效"
        elif rules.profile_conservative() and t["level"] == Level.ADVANCED:
            reason = "保守模式:保护档案未加载"
        elif (not session.is_admin and t["level"] == Level.ADVANCED
              and _target_is_system_only(t)):
            reason = "需要管理员权限"
        if reason:
            session.skipped.append({"id": t["id"], "name": t["name"], "reason": reason})
        else:
            kept.append(t)
    targets = kept
    for line in _describe_skipped(session.skipped):
        say(line)
    if not targets:
        session.ok = False
        session.message = "筛选后没有可执行的清理项(全部需要更高权限或已被剔除)"
        return session

    session.targets = targets

    # 3) 界面汇总确认(GUI 专用;CLI 用 --yes / 交互确认)
    if ui_confirm is not None:
        try:
            if not ui_confirm(session):
                session.ok = False
                session.message = "用户取消"
                return session
        except Exception as exc:                       # 任务边界:交互异常一律中止
            session.ok = False
            session.message = f"确认交互失败: {exc}"
            return session

    # 4) 高级项门禁:默认拒绝,只认 --allow-advanced 或 GUI 逐项强确认
    advanced = [t for t in targets if t["level"] == Level.ADVANCED]
    if advanced:
        allowed = bool(allow_advanced)
        via_ui_confirm = False
        if not allowed and confirm_advanced is not None:
            via_ui_confirm = True
            try:
                allowed = bool(confirm_advanced(advanced))
            except Exception:
                allowed = False
        if not allowed:
            session.ok = False
            if via_ui_confirm:
                # GUI 路径:用户逐项确认时点了取消 / 拒绝建还原点
                session.message = "已取消:高级项未通过逐项确认"
            else:
                session.message = (
                    f"本次包含 {len(advanced)} 个高级系统操作,已拒绝执行;"
                    "命令行需显式加 --allow-advanced(界面需逐项确认)"
                )
            return session

    # 5) 还原点:有高级项就要求创建成功;管理员失败即中止(CLI 与 GUI 一致)
    session.advanced = advanced
    session.needs_restore_point = bool(advanced)
    if advanced and not dry_run:
        say("[备份] 高级项清理前创建系统还原点 ...")
        session.restore_point_ok = bool(winapi.create_restore_point())
        if not session.restore_point_ok:
            if session.is_admin:
                session.ok = False
                session.message = (
                    "高级项清理前必须先创建还原点,但创建失败,已中止"
                    "(请检查系统保护是否开启)"
                )
                return session
            # 非管理员无法创建还原点(VSS 需要提权);剩下的高级文件项仍可尝试
            say("⚠ 还原点创建失败(非管理员无法创建);"
                "高级文件项会继续,受保护/无权限的项会被逐个跳过")
        else:
            say("[备份] 还原点已创建")
    return session
