"""
engine.session —— 一次性清理会话的准备逻辑(零 tkinter 依赖)
=========================================================

搬迁自 cleaner.py 的 prepare_session():GUI 与 CLI 共用同一套
「加载白名单 / 过滤系统级项 / 高级项两道闸 / 选删除策略」逻辑,
这样两端不再有行为差(审查报告 P1-1)。
"""

from engine.disk import normalize_drive
from engine.scanner import load_whitelist, sanitize_path_prefixes
from engine.targets import DELETE_POLICY, DELETE_POLICY_DEFAULT, Level, _SYSTEM_DRIVE
from engine.scanner import _target_is_system_only
from engine.winapi import is_admin


def prepare_session(targets, *, whitelist=None, allow_advanced: bool = False,
                    admin: bool = None, drive: str = None, policy=None) -> dict:
    """**一次性清理会话的准备逻辑** —— GUI 与 CLI 共用,消除两端行为差(P1-1)。

    T1FIX:以前 GUI 每次清理都加载白名单、高级项要逐项确认 + 强制还原点;
    而 `--cli` 与 `--clean --yes` 完全绕过白名单,把 dism /resetbase、
    vssadmin delete shadows、powercfg /h off 一起执行 —— 不可逆且无还原点。

    返回 {targets, whitelist, policy, admin, drive, notes}。
    """
    notes = []
    wl = whitelist
    if wl is None:
        wl = load_whitelist()
    try:
        wl = {
            "extensions": list(wl.get("extensions", [])),
            "path_prefixes": sanitize_path_prefixes(wl.get("path_prefixes", [])),
        }
    except Exception:
        wl = {"extensions": [], "path_prefixes": []}

    use_admin = is_admin() if admin is None else bool(admin)
    picked = list(targets)

    target_drive = normalize_drive(drive) if drive else _SYSTEM_DRIVE
    if target_drive != _SYSTEM_DRIVE:
        system_only = [t for t in picked if _target_is_system_only(t)]
        if system_only:
            picked = [t for t in picked if not _target_is_system_only(t)]
            notes.append(
                f"目标为 {target_drive} 盘,已跳过 {len(system_only)} 个系统级操作"
                f"(仅对系统盘生效): {', '.join(t['id'] for t in system_only)}"
            )

    advanced = [t for t in picked if t["level"] == Level.ADVANCED]
    if advanced:
        if not use_admin:
            picked = [t for t in picked if t["level"] != Level.ADVANCED]
            notes.append(
                f"当前非管理员,已跳过 {len(advanced)} 个高级项: "
                f"{', '.join(t['id'] for t in advanced)}"
                f"(用管理员身份运行可执行系统级清理)"
            )
        elif not allow_advanced:
            picked = [t for t in picked if t["level"] != Level.ADVANCED]
            notes.append(
                f"高级项不可逆(组件存储 ResetBase / 关闭休眠 / 删卷影副本),"
                f"默认不执行。已跳过 {len(advanced)} 个: "
                f"{', '.join(t['id'] for t in advanced)};"
                f"确需执行请显式加 --allow-advanced"
            )

    return {
        "targets": picked,
        "whitelist": wl,
        "policy": policy if policy is not None else DELETE_POLICY,
        "admin": use_admin,
        "drive": target_drive,
        "notes": notes,
    }
