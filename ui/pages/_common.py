"""页面层共用能力：删除策略文案派生 + 目录配对校验 + 删除执行 + 强确认。

设计要点（P0-1 / P2-10 配套）
---------------------------
1. 删除方式文案**不写死**，只有一个来源：
   - 已接线 ``ui.components.policy_text``（T4 提供的单一文案出处）；
   - 当前生效策略由 :func:`resolve_delete_policy` 统一判定，优先级
     ``explicit`` > 引擎 ``DELETE_POLICY``（运行时开关）> 本次动作页面的实际策略
     （``PAGE_POLICY``，例如相同文件比对页走回收站）> 引擎 ``DELETE_POLICY_DEFAULT``
     > ``policy_text.DEFAULT_DELETE_POLICY``。
2. 取引擎能力的唯一入口是 :func:`_core_attr`：既支持把 cleaner 模块对象直接当
   core 传进来（ui/app.py 的用法），也支持带 ``.core`` 的壳对象。页面顶层不
   import cleaner，避免 cleaner → ui.app → ui.pages 的循环导入。
3. 删除统一走引擎的单一入口 ``core.delete_path``（``policy`` 参数决定回收站/永久），
   调用方不再自己拼 move_to_recycle_bin / os.remove。

cleaner.py 侧依赖的接口名（本文件只读这些名字）：
  DeletePolicy              枚举：RECYCLE / PURGE
  DELETE_POLICY_DEFAULT     默认策略
  delete_path(path, *, policy=..., is_dir=None) -> bool   唯一删除入口
  ask_typed_confirmation(parent, title, prompt, expected) -> bool   强确认
可选（提供即自动接线）：
  DELETE_POLICY             运行时可改的当前策略；``set_delete_policy(name)`` 一并提供更好
"""

import os
import tkinter as tk

from ui.components import policy_text
from ui.theme import tokens

# 只有「删除此组两侧」这类毁掉两份副本的操作才要求敲这个词
DESTRUCTIVE_KEYWORD = "DELETE"


class _MissingType:
    def __repr__(self):
        return "<missing>"

    def __bool__(self):
        return False


_MISSING = _MissingType()


# ---------------- 引擎能力取用 ----------------


def _core_attr(core, *names):
    """按顺序在 core 上找第一个存在的引擎能力（找不到返回 _MISSING）。"""
    modules = [core]
    inner = getattr(core, "core", None)
    if inner is not None and inner is not core:
        modules.append(inner)
    for module in modules:
        if module is None:
            continue
        for name in names:
            value = getattr(module, name, _MISSING)
            if value is not _MISSING:
                return value
    return _MISSING


def _engine_policy_value(value):
    """把引擎侧策略值（DeletePolicy 成员 / 字符串）转成 policy_text 认识的策略名。"""
    if value is None or value is _MISSING:
        return None
    text = str(getattr(value, "value", value)).strip().lower()
    if text in ("recycle", "recycle_bin", "recyclebin", "bin", "trash", "回收站"):
        return policy_text.RECYCLE
    if text in ("purge", "permanent", "delete", "hard", "永久", "永久删除"):
        return policy_text.PERMANENT
    if text in ("review", "readonly", "read_only", "只读"):
        return policy_text.REVIEW
    return text or None


def resolve_delete_policy(core, explicit=None, page=None):
    """返回当前应生效的删除策略名（recycle / permanent / review）。

    参数
    ----
    explicit : 调用方已经确定的策略（优先级最高，例如确认框里写明的那一条）。
    page     : 页面键（policy_text.PAGE_POLICY 的键，例如 "same" / "junk"）。
    """
    if explicit:
        return policy_text.normalize_policy(explicit)

    for name in ("DELETE_POLICY", "DELETE_POLICY_DEFAULT"):
        value = _core_attr(core, name)
        if value is not _MISSING and value is not None:
            policy = _engine_policy_value(value)
            if policy:
                return policy_text.normalize_policy(policy)

    if page:
        return policy_text.normalize_policy(policy_text.page_policy(page, core))
    return policy_text.normalize_policy(None)


def describe_delete_policy(core, explicit=None, page=None, short=False):
    """按真实策略生成说明句（单一出处：ui.components.policy_text）。"""
    return policy_text.describe_delete_policy(
        resolve_delete_policy(core, explicit=explicit, page=page), short=short)


def confirm_hint(core, explicit=None, page=None):
    """二次确认框里的风险提示；可恢复/只读时为空字符串。"""
    return policy_text.confirm_hint(
        resolve_delete_policy(core, explicit=explicit, page=page))


def confirm_title(core, explicit=None, page=None):
    """确认框标题（「确认删除」/「确认清理」）。"""
    return policy_text.confirm_title(
        resolve_delete_policy(core, explicit=explicit, page=page))


def action_word(core, explicit=None, page=None):
    """动作词（「删除」/「清理」/「比较」）。"""
    return policy_text.action_word(
        resolve_delete_policy(core, explicit=explicit, page=page))


def policy_choice_available(core):
    """引擎是否已提供可改的删除方式开关（P1-1）。

    只有 cleaner 暴露 ``DELETE_POLICY``（或 ``set_delete_policy()``）时才返回 True，
    否则设置页只展示当前实际方式，不摆一个按了没用的开关。
    """
    if _core_attr(core, "set_delete_policy") is not _MISSING:
        return True
    return _core_attr(core, "DELETE_POLICY") is not _MISSING


def set_engine_policy(core, policy):
    """把策略写到引擎；成功返回 True。

    优先 ``set_delete_policy()``；没有该函数但有 ``DELETE_POLICY`` 时直接赋值。
    引擎尚未提供开关时返回 False（调用方应如实说明「待接线」）。
    """
    policy = policy_text.normalize_policy(policy)
    setter = _core_attr(core, "set_delete_policy")
    if callable(setter):
        for arg in (_enum_like(core, policy), policy):
            try:
                setter(arg)
                return True
            except Exception:
                continue
        return False
    for module in (core, getattr(core, "core", None)):
        if module is not None and hasattr(module, "DELETE_POLICY"):
            try:
                setattr(module, "DELETE_POLICY", _enum_like(core, policy))
                return True
            except Exception:
                return False
    return False


def _enum_like(core, policy):
    """把策略名转成引擎的 DeletePolicy 成员（引擎没有枚举时原样返回字符串）。"""
    enum_cls = _core_attr(core, "DeletePolicy")
    attribute = {"recycle": "RECYCLE", "permanent": "PURGE", "review": "REVIEW"}.get(policy)
    if enum_cls is not _MISSING and attribute:
        member = getattr(enum_cls, attribute, None)
        if member is not None:
            return member
    return policy


# ---------------- 目录配对校验 ----------------


def _norm_path(path):
    try:
        return os.path.normcase(os.path.abspath(os.path.expanduser(path or "")))
    except Exception:
        return os.path.normcase(path or "")


def validate_dir_pair(dir_a, dir_b, what_a="文件夹 A", what_b="文件夹 B"):
    """校验一对目录能不能拿来比对，返回 (abs_a, abs_b, 错误文案)。

    规则（P2-10）：两边都必须存在且是目录、不能是同一个目录、也不能互相包含。
    互相包含时「删除一侧」会连带删掉对面的比对基准，结果表整体失真，所以直接挡下。
    校验通过时第三个元素为 None。
    """
    if not dir_a or not os.path.isdir(dir_a):
        return None, None, f"{what_a} 不存在或未选择"
    if not dir_b or not os.path.isdir(dir_b):
        return None, None, f"{what_b} 不存在或未选择"

    abs_a, abs_b = _norm_path(dir_a), _norm_path(dir_b)
    if abs_a == abs_b:
        return None, None, f"{what_a} 与 {what_b} 是同一个目录，请选择两个不同的文件夹"
    try:
        common = os.path.commonpath([abs_a, abs_b])
    except ValueError:  # 跨盘符时 commonpath 抛错，说明必然互不包含
        return abs_a, abs_b, None
    if common in (abs_a, abs_b):
        nested = what_a if common == abs_a else what_b
        outer = what_b if common == abs_a else what_a
        return None, None, f"{nested} 位于 {outer} 之内，两个目录不能互相包含"
    return abs_a, abs_b, None


# ---------------- 强确认 ----------------


def typed_confirm(core, parent, title, prompt, expected=DESTRUCTIVE_KEYWORD):
    """强确认：用户必须敲入 expected（默认 DELETE）才返回 True。

    优先用引擎侧 ``ask_typed_confirmation``（唯一实现，样式与既有高危项一致），
    拿不到时退回本文件的本地实现，保证旧引擎上也能用。
    """
    asker = _core_attr(core, "ask_typed_confirmation")
    if callable(asker):
        try:
            return bool(asker(parent, title, prompt, expected))
        except Exception:
            return False
    return local_typed_confirm(parent, title, prompt, expected)


def local_typed_confirm(parent, title, prompt, expected=DESTRUCTIVE_KEYWORD):
    """引擎无 ask_typed_confirmation 时的本地等价实现（不引入新依赖）。"""
    root = parent.winfo_toplevel() if parent is not None else tk.Toplevel()
    dlg = tk.Toplevel(root)
    dlg.title(title)
    dlg.resizable(False, False)
    dlg.transient(root)
    try:
        dlg.grab_set()
    except Exception:
        pass

    result = {"ok": False}
    body = tk.Frame(dlg, padx=tokens.LG, pady=tokens.MD)
    body.pack(fill=tk.BOTH, expand=True)
    tk.Label(body, text=prompt, justify=tk.LEFT, anchor="w",
             wraplength=460).pack(fill=tk.X)
    entry_var = tk.StringVar(value="")
    entry = tk.Entry(body, textvariable=entry_var, width=24)
    entry.pack(fill=tk.X, pady=(tokens.MD, tokens.SM))
    entry.focus_set()

    def _on_ok(_event=None):
        if entry_var.get().strip() == expected:
            result["ok"] = True
        dlg.destroy()

    def _on_cancel(_event=None):
        result["ok"] = False
        dlg.destroy()

    buttons = tk.Frame(body)
    buttons.pack(fill=tk.X)
    tk.Button(buttons, text="取消", command=_on_cancel, width=10).pack(side=tk.RIGHT)
    tk.Button(buttons, text="确认删除", command=_on_ok, width=12).pack(
        side=tk.RIGHT, padx=(0, tokens.SM))
    entry.bind("<Return>", _on_ok)
    dlg.bind("<Escape>", _on_cancel)
    dlg.protocol("WM_DELETE_WINDOW", _on_cancel)
    try:
        root.update_idletasks()
        dlg.update_idletasks()
        x = root.winfo_rootx() + (root.winfo_width() - dlg.winfo_width()) // 2
        y = root.winfo_rooty() + (root.winfo_height() - dlg.winfo_height()) // 3
        dlg.geometry(f"+{max(0, x)}+{max(0, y)}")
    except Exception:
        pass
    root.wait_window(dlg)
    return result["ok"]


# ---------------- 删除执行 ----------------


def delete_paths(core, paths, policy=None, permanent=False):
    """删除一组路径，返回 (成功路径列表, 失败路径列表)。

    - 唯一入口是引擎的 ``core.delete_path(path, policy=...)``；
    - ``permanent=True`` 表示调用方明确要求「内容彻底删除」，显式传 PURGE；
    - 引擎没有 ``delete_path`` 时（旧版本）退回按 policy 调 move_to_recycle_bin，
      再退回 os.remove/rmtree —— 任何一步失败都如实计入失败列表。
    """
    unique = list(dict.fromkeys(p for p in paths if p))
    done, failed = [], []
    if not unique:
        return done, failed

    effective = (policy_text.PERMANENT if permanent
                 else policy_text.normalize_policy(policy)
                 if policy else resolve_delete_policy(core))
    engine_policy = _enum_like(core, effective)

    deleter = _core_attr(core, "delete_path")
    if callable(deleter):
        for kwargs in ({"policy": engine_policy}, {"policy": effective}, {}):
            try:
                for path in unique:
                    try:
                        ok = bool(deleter(path, **kwargs))
                    except TypeError:
                        raise
                    except Exception:
                        ok = False
                    (done if ok else failed).append(path)
                return done, failed
            except TypeError:
                done, failed = [], []
                continue
        return done, failed

    if effective == policy_text.RECYCLE:
        mover = _core_attr(core, "move_to_recycle_bin")
        if callable(mover):
            for path in unique:
                try:
                    ok = bool(mover(path))
                except Exception:
                    ok = False
                (done if ok else failed).append(path)
            return done, failed
        # 引擎没有回收站能力：如实降级为永久删除，文案由调用方按实际策略渲染

    import shutil
    for path in unique:
        try:
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            else:
                os.remove(path)
        except OSError:
            failed.append(path)
        else:
            done.append(path)
    return done, failed


def deleted_phrase(core, policy=None, permanent=False):
    """「已删除 N 个文件」里那个动作短语（随策略变化）。"""
    if permanent:
        return "永久删除"
    effective = policy_text.normalize_policy(policy) if policy else resolve_delete_policy(core)
    if policy_text.is_recoverable(effective) and os.name == "nt":
        return "移入回收站"
    return "永久删除"


def open_parent_folder(core, path):
    """打开文件所在目录（Windows 下用 explorer，失败时返回 False）。"""
    if not path:
        return False
    try:
        os.startfile(os.path.dirname(path))
        return True
    except Exception:
        return False