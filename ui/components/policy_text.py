"""删除策略的单一文案来源：界面承诺必须和引擎真实行为一致。

为什么要有这个模块（审查报告 P0-1）
-----------------------------------
引擎里其实存在三种删除方式，可恢复性完全不同：

1. ``recycle`` —— ``core.move_to_recycle_bin()`` / ``move_to_recycle_bin_batch()``，
   走 Windows ``SHFileOperationW`` + ``FOF_ALLOWUNDO``，文件进回收站，**可以恢复**。
   目前 findsame / folder_sync 两条页面的删除走这条路。
2. ``permanent`` —— ``core.safe_remove_file()`` / ``core.safe_remove_dir()`` /
   ``scan+delete`` 这类直接 ``unlink``/``rmtree`` 的路径，**不可恢复**
   （垃圾清理 Tab、Cleaner 引擎、无头 ``--clean`` 都走这条）。
3. ``review`` —— 只读比对，不删任何东西（目录比较、只看不改的同步检查）。

旧界面把「删除默认移入回收站，可恢复」当成一句通用说明挂在概览/设置/清理页上，
而实际上点「清理」时用的是永久删除 —— 这是会让人丢掉数据的错误承诺。
所以文案只能由这里生成，并且**按策略取值**：每句承诺都从 ``CAPABILITIES``
查表得来，调用方不允许自己拼「移入回收站」这种字面量。

用法::

    from ui.components.policy_text import (
        DEFAULT_DELETE_POLICY, describe_delete_policy, describe_from_core,
    )

    # 页面说明（不带具体策略，指向「你实际会用的那条」）
    HintLabel(self, core, describe_delete_policy(DEFAULT_DELETE_POLICY))

    # 确认对话框：把策略写进正文（回收站要说「可恢复」，永久删除要说「不可恢复」）
    messagebox.askyesno(
        f"确认{ACTION_TITLE[policy]}",
        f"{describe_delete_policy(policy)}\n\n将删除 {n} 个文件：{preview}",
    )

策略名的兜底
------------
默认策略来自引擎模块：``getattr(core, "DELETE_POLICY_DEFAULT", DEFAULT_DELETE_POLICY)``。
组件层不硬编码「回收站」，是因为引擎侧可能会改默认值；``core`` 里没有这个常量时
退回本模块的 ``DEFAULT_DELETE_POLICY``（取值见下），并且 :func:`describe_from_core`
会顺手把「本次来源」标出来，便于排查。
"""

from __future__ import annotations

from typing import Optional

# ---- 策略名常量 ----------------------------------------------------------

RECYCLE = "recycle"
PERMANENT = "permanent"
REVIEW = "review"

# 兜底默认值：与 cleaner.py 的实际行为保持一致（清理链路目前是永久删除）。
# 一旦引擎把默认策略改成回收站，只需在 core 里定义 DELETE_POLICY_DEFAULT，
# 界面文案会自动跟着变，不需要动这里的兜底。
DEFAULT_DELETE_POLICY = PERMANENT

ALL_POLICIES = (RECYCLE, PERMANENT, REVIEW)

# ---- 能力表：每句话的唯一出处 --------------------------------------------
#
# 字段说明：
#   recoverable  : 删完还能不能找回来（False 的场合必须在界面上说清楚）
#   recycle      : 是否经过回收站
#   writes       : 是否改动磁盘（False = 只读操作，可以放心点）
#   action       : 按钮/对话框标题用的动作词（「删除」/「清理」/「比较」）
#   short        : 一行短句（表格、信息行用）
#   long         : 完整说明（说明段、确认框正文用）
#   confirm_hint : 二次确认框里补的一句风险提示（只有不可恢复才有）
#
CAPABILITIES = {
    RECYCLE: {
        "recoverable": True,
        "recycle": True,
        "writes": True,
        "action": "删除",
        "short": "移入回收站，可从回收站恢复",
        "long": "删除的文件会移入 Windows 回收站，可在清空回收站前从回收站恢复。",
        "confirm_hint": "",
    },
    PERMANENT: {
        "recoverable": False,
        "recycle": False,
        "writes": True,
        "action": "清理",
        "short": "直接永久删除，不可恢复",
        "long": ("清理会直接删除文件，不经过回收站，删除后无法恢复。"
                 "请在执行前核对勾选项。"),
        "confirm_hint": "此操作不可撤销，请确认后再继续。",
    },
    REVIEW: {
        "recoverable": False,
        "recycle": False,
        "writes": False,
        "action": "比较",
        "short": "只读比对，不会删除或修改任何文件",
        "long": "该操作只读取文件内容做比对，不会删除或修改任何文件。",
        "confirm_hint": "",
    },
}

# ---- 动作标题：对话框/按钮统一措辞 --------------------------------------

ACTION_TITLE = {name: cap["action"] for name, cap in CAPABILITIES.items()}

# 确认框标题：「确认删除」/「确认清理」/「确认比较」
CONFIRM_TITLE = {name: f"确认{cap['action']}" for name, cap in CAPABILITIES.items()}


def normalize_policy(policy: Optional[str]) -> str:
    """把任意输入归一成已知策略名；未知值退回 DEFAULT_DELETE_POLICY。

    为什么要归一：页面可能从配置、core 常量、甚至用户输入拿到策略名，
    一个拼错的值不应该让界面显示空白说明（那等于什么风险都没提示）。
    """
    if not policy:
        return DEFAULT_DELETE_POLICY
    key = str(policy).strip().lower()
    aliases = {
        "bin": RECYCLE,
        "trash": RECYCLE,
        "recycle_bin": RECYCLE,
        "回收站": RECYCLE,
        "perm": PERMANENT,
        "delete": PERMANENT,
        "hard": PERMANENT,
        "永久": PERMANENT,
        "永久删除": PERMANENT,
        "readonly": REVIEW,
        "read_only": REVIEW,
        "dry_run": REVIEW,
        "只读": REVIEW,
    }
    key = aliases.get(key, key)
    return key if key in CAPABILITIES else DEFAULT_DELETE_POLICY


def capability(policy: Optional[str]) -> dict:
    """取策略能力表（未知策略按 DEFAULT_DELETE_POLICY 处理）。"""
    return CAPABILITIES[normalize_policy(policy)]


def is_recoverable(policy: Optional[str]) -> bool:
    """删完能不能找回。确认框里要不要写「不可恢复」就看它。"""
    return bool(capability(policy)["recoverable"])


def is_readonly(policy: Optional[str]) -> bool:
    """是否只读操作（只有 REVIEW 为真）。"""
    return not capability(policy)["writes"]


def describe_delete_policy(policy: Optional[str] = None,
                           short: bool = False) -> str:
    """生成一句删除策略说明。

    参数
    ----
    policy : 策略名（recycle / permanent / review，允许别名）；None 用兜底默认值。
    short  : True 返回一行短句（表格/信息行），False 返回完整说明（说明段/确认框）。

    >>> describe_delete_policy("recycle", short=True)
    '移入回收站，可从回收站恢复'
    """
    cap = capability(policy)
    return cap["short"] if short else cap["long"]


def confirm_hint(policy: Optional[str] = None) -> str:
    """二次确认框里的风险提示（可恢复/只读时为空字符串）。"""
    return capability(policy)["confirm_hint"]


def action_word(policy: Optional[str] = None) -> str:
    """动作词：「删除」/「清理」/「比较」，用于按钮与标题。"""
    return capability(policy)["action"]


def confirm_title(policy: Optional[str] = None) -> str:
    """确认框标题：「确认删除」/「确认清理」。"""
    return CONFIRM_TITLE[normalize_policy(policy)]


# ---- 与 core 对接 --------------------------------------------------------


def policy_from_core(core) -> str:
    """从引擎模块对象读默认删除策略（没有该常量时用兜底值）。

    core 是 cleaner.py 模块本身（ui 层通过 main() 传入的模块对象）。
    """
    raw = getattr(core, "DELETE_POLICY_DEFAULT", None)
    return normalize_policy(raw)


def describe_from_core(core, short: bool = False) -> str:
    """按 core 的真实策略生成说明，避免界面承诺与引擎脱节。"""
    return describe_delete_policy(policy_from_core(core), short=short)


def policy_sources(core=None) -> dict:
    """诊断用：当前生效的策略与它从哪来。

    返回 {"policy": ..., "source": "core" | "fallback"}。
    设置页可以把它显示出来，排查「为什么文案说回收站，实际却是永久删除」。
    """
    if core is not None and getattr(core, "DELETE_POLICY_DEFAULT", None):
        return {"policy": normalize_policy(core.DELETE_POLICY_DEFAULT), "source": "core"}
    return {"policy": DEFAULT_DELETE_POLICY, "source": "fallback"}


# ---- 各页面「实际会用到」的策略 ------------------------------------------
#
# 这样页面可以写 describe_delete_policy(PAGE_POLICY["junk"]) 而不是自己拼句子，
# 引擎改行为时也只改这张表一处（审查报告 P0-1 的接线点）。
PAGE_POLICY = {
    "junk": PERMANENT,        # 垃圾清理：Cleaner 引擎直接 unlink/rmtree
    "large": RECYCLE,         # 大文件 / 文件夹大小：move_to_recycle_bin
    "folder": RECYCLE,
    "duplicate": RECYCLE,     # 重复文件：move_to_recycle_bin_batch
    "same": RECYCLE,          # 相同文件比对：core.move_to_recycle_bin
    "sync": RECYCLE,          # 文件夹同步：只进回收站，失败保留
    "compare": REVIEW,        # 目录比较：只读
    "overview": None,         # 概览没有自己的删除动作，用默认策略
}

# 所有会出现「删除/清理」的页面统一说明句（概览/设置的提示行用这句）
SIDE_EFFECT_NOTICE = "各功能的删除方式不同，执行前请看该页面自己的说明。"


def page_policy(key: str, core=None) -> str:
    """取某页面的删除策略；表里为 None 的页（概览）退回 core 的默认策略。"""
    policy = PAGE_POLICY.get(key)
    if policy is None:
        return policy_from_core(core) if core is not None else DEFAULT_DELETE_POLICY
    return policy


def describe_page(key: str, core=None, short: bool = False) -> str:
    """按页面生成删除策略说明（页面侧一行调用即可）。"""
    return describe_delete_policy(page_policy(key, core), short=short)


__all__ = [
    "ACTION_TITLE",
    "ALL_POLICIES",
    "CAPABILITIES",
    "CONFIRM_TITLE",
    "DEFAULT_DELETE_POLICY",
    "PAGE_POLICY",
    "PERMANENT",
    "RECYCLE",
    "REVIEW",
    "SIDE_EFFECT_NOTICE",
    "action_word",
    "capability",
    "confirm_hint",
    "confirm_title",
    "describe_delete_policy",
    "describe_from_core",
    "describe_page",
    "is_readonly",
    "is_recoverable",
    "normalize_policy",
    "page_policy",
    "policy_from_core",
    "policy_sources",
]


if __name__ == "__main__":  # 手查文案用：python -m ui.components.policy_text
    for _name in ALL_POLICIES:
        print(f"[{_name}] short : {describe_delete_policy(_name, short=True)}")
        print(f"[{_name}] long  : {describe_delete_policy(_name)}")
        print(f"[{_name}] title : {confirm_title(_name)}  hint: {confirm_hint(_name)}")
    print("page →", {k: page_policy(k) for k in PAGE_POLICY})