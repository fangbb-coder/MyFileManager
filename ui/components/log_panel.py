"""日志抽屉：默认收起，展开后固定 6 行，支持级别过滤、清空与折叠态计数徽标。

2026-12-20（审查报告 P2-7）改动要点 —— 为什么这么改
---------------------------------------------------
旧实现的 `log()` 第一行是 `if not self.expanded: return`。日志抽屉默认收起，
于是**所有日志在收起状态下被直接丢弃**：扫描报错、清理失败的条目一条都不留，
用户事后展开也看不到任何历史，只能对着一个空面板猜刚才发生了什么。

现在的行为：
1. `log()` 永远先把条目写进内存环形缓冲（deque，默认上限 2000 行），
   再决定要不要画到界面上 —— 「丢弃」只剩下「超过上限被挤掉」这一种情况。
2. 展开时把缓冲区按当前级别过滤「回放」一遍；抽屉开着时则是增量追加。
   回放前会清空展示区，避免同一批日志画两遍。
3. 收起状态下出现 warn / err（以及只挂了 warn、但 err 计数为 0 时的橙色提示）时，
   在抽屉标题按钮右侧显示计数徽标，提示「抽屉里有没看过的错误」。
4. `clear()` 清空的是缓冲区本身，而不是只擦界面 —— 否则展开时回放会把
   「已经清掉的历史」又贴回来。

向后兼容：构造签名 `LogDrawer(parent, core, expanded=False)` 与
`toggle() / log() / clear()` 保持不变（`toggle()` 额外返回切换后的状态，
旧调用方忽略返回值即可）。ui/app.py 用到的 `text / container / toggle_btn` 属性
也都保留。
"""

from __future__ import annotations

import tkinter as tk
from collections import deque
from datetime import datetime
from tkinter import scrolledtext

from ui.components.buttons import make_button
from ui.theme import tokens

# 内存缓冲上限：2000 行 ≈ 一次完整扫描 + 清理的日志量。
# 再往上留的意义不大，反而会在展开回放时卡顿。
BUFFER_MAXLEN = 2000

# 徽标刷新节流：100ms 内的多条日志只重画一次徽标，避免刷屏时反复 configure。
BADGE_REFRESH_MS = 100

LEVELS = ("info", "ok", "warn", "err")

LEVEL_PREFIX = {
    "info": "  ",
    "ok": "[OK] ",
    "warn": "[!] ",
    "err": "[X] ",
}


class LogBuffer:
    """日志缓冲的最小逻辑单元（不依赖 Tk，便于无界面测试）。

    只负责「存哪些行、怎么过滤、计数怎么算」；画到哪个 Text 由 LogDrawer 决定。
    """

    def __init__(self, maxlen: int = BUFFER_MAXLEN):
        self.maxlen = max(1, int(maxlen))
        # 纯 Python 实现而不是 deque(maxlen=...)：需要拿到「被挤掉的是哪一行」。
        self._lines = deque()
        self.dropped = 0          # 因超上限被挤掉的行数

    # ---------- 写入 ----------

    def append(self, stamp: str, level: str, message: str) -> str:
        """存入一行，返回实际入缓冲的文本。"""
        line = f"[{stamp}] {LEVEL_PREFIX.get(level, '  ')}{message}"
        self._lines.append((level, line))
        while len(self._lines) > self.maxlen:
            self._lines.popleft()
            self.dropped += 1
        return line

    # ---------- 读取 ----------

    def __len__(self):
        return len(self._lines)

    @property
    def lines(self):
        return self._lines

    def snapshot(self, visible_levels=None):
        """按级别过滤后的行列表；visible_levels 为 None 表示不过滤。"""
        if visible_levels is None:
            return [line for _level, line in self._lines]
        visible = set(visible_levels)
        return [line for level, line in self._lines if level in visible]

    def count(self, *levels) -> int:
        """统计指定级别的行数。"""
        want = set(levels)
        return sum(1 for level, _line in self._lines if level in want)

    def tail(self, n: int = 6):
        """最近 n 行的文本（用于调试/测试断言「最后一条是什么」）。"""
        return [line for _level, line in list(self._lines)[-max(0, n):]]

    def clear(self) -> None:
        self._lines.clear()
        self.dropped = 0


class _EmptyIntVar:
    """无 Tk 环境下的最小 IntVar 替身：只供级别过滤在测试里使用。"""

    def __init__(self, value=1):
        self._value = value

    def get(self):
        return self._value

    def set(self, value):
        self._value = value


class LogDrawer(tk.Frame):
    """可折叠日志抽屉（默认收起，展开后 6 行）。

    新增（相对旧版）：
    - 日志始终进缓冲，收起不再丢；
    - 收起时遇到 warn/err 在标题上显示「日志 (3)」徽标；
    - `set_min_level()` / `apply_filters()` / `replay()` / `buffer` 供页面复用。
    """

    def __init__(self, parent, core, expanded=False, maxlen: int = BUFFER_MAXLEN):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)
        self.core = core
        self.expanded = False
        self.buffer = LogBuffer(maxlen=maxlen)
        # 未读计数：抽屉收起期间累积的 warn / err 条数，展开后清零
        self.unread_warn = 0
        self.unread_err = 0
        self.total_unread = 0
        self._badge_after = None
        self._base_title = "日志"

        head = tk.Frame(self, bg=WC.BG)
        head.pack(fill=tk.X)
        self.head = head

        self.toggle_btn = make_button(
            head, core, "日志  ▾", self.toggle, kind="ghost",
            font=tokens.FONT_SMALL, padx=tokens.SM, pady=2,
        )
        self.toggle_btn.pack(side=tk.LEFT)

        # 徽标：独立的 Label 而不是改按钮文字 —— 按钮标题带计数后，
        # 主题切换（recolor_tree 按颜色映射重着色）与悬停效果都会变得难预测。
        self.badge_lbl = tk.Label(
            head, text="", font=tokens.FONT_SMALL,
            bg=WC.BG, fg=WC.ORANGE, padx=tokens.XS,
            cursor="hand2",
        )
        # 徽标只在有未读时 pack（见 _refresh_badge），否则不占位
        self.badge_lbl.bind("<Button-1>", lambda _e: self.toggle())

        self.levels = {
            "info": tk.IntVar(value=1),
            "ok": tk.IntVar(value=1),
            "warn": tk.IntVar(value=1),
            "err": tk.IntVar(value=1),
        }
        self._level_traces = {}
        filter_row = tk.Frame(head, bg=WC.BG)
        filter_row.pack(side=tk.LEFT, padx=(tokens.MD, 0))
        self.filter_row = filter_row
        for label, key, color in (
            ("信息", "info", WC.TEXT2),
            ("成功", "ok", WC.SUCCESS),
            ("警告", "warn", WC.ORANGE),
            ("错误", "err", WC.RED),
        ):
            tk.Checkbutton(
                filter_row, text=label, variable=self.levels[key],
                bg=WC.BG, fg=color, activebackground=WC.BG,
                activeforeground=color, selectcolor=WC.CARD,
                font=tokens.FONT_SMALL, relief="flat", bd=0,
                highlightthickness=0,
            ).pack(side=tk.LEFT, padx=2)
            # 取消勾选某个级别时，展开的日志区要立刻跟着过滤（旧版只在
            # 新增日志时过滤，用户改了勾选却看不到变化，像是过滤器坏了）
            try:
                self._level_traces[key] = self.levels[key].trace_add(
                    "write", lambda *a: self.replay())
            except Exception:
                pass

        self.clear_btn = make_button(
            head, core, "清空", self.clear, kind="ghost",
            font=tokens.FONT_SMALL, padx=tokens.SM, pady=2,
        )
        self.clear_btn.pack(side=tk.RIGHT)

        self.container = tk.Frame(self, bg=WC.CARD, highlightthickness=1,
                                  highlightbackground=WC.BORDER_LIGHT)
        self.text = scrolledtext.ScrolledText(
            self.container, bg=WC.LOG_BG, fg=WC.LOG_FG,
            font=tokens.FONT_LOG, relief="flat", bd=0,
            insertbackground=WC.LOG_FG, height=6, wrap=tk.WORD,
            highlightthickness=0,
        )
        self.text.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)
        self.text.config(state=tk.DISABLED)

        if expanded:
            self.toggle()

    # ---------------- 折叠 / 展开 ----------------

    def toggle(self):
        """切换展开状态，返回切换后的 expanded 布尔值（旧调用方可忽略）。"""
        self.expanded = not self.expanded
        if self.expanded:
            self.container.pack(fill=tk.X, pady=(tokens.XS, 0))
            self.toggle_btn.config(text="日志  ▴")
            # 展开：回放缓冲 + 清掉未读计数（用户此刻已经看见历史了）
            self.unread_warn = 0
            self.unread_err = 0
            self.total_unread = 0
            self.replay()
            self._refresh_badge()
        else:
            self.container.pack_forget()
            self.toggle_btn.config(text="日志  ▾")
            self._refresh_badge()
        return self.expanded

    def expand(self):
        """显式展开（已展开时无动作）。"""
        if not self.expanded:
            self.toggle()
        return self.expanded

    def collapse(self):
        """显式收起（已收起时无动作）。"""
        if self.expanded:
            self.toggle()
        return self.expanded

    # ---------------- 写入 ----------------

    def log(self, message, level="info"):
        """追加一条日志。

        P2-7 修复：不再因为「收起」而 return。条目必须进缓冲，否则用户
        事后展开看不到任何扫描/清理错误 —— 错过的往往正是失败的线索。
        """
        level = level if level in LEVELS else "info"
        stamp = datetime.now().strftime("%H:%M:%S")
        line = self.buffer.append(stamp, level, message)

        if self.expanded:
            if self._level_visible(level):
                self._append_text(line)
        else:
            # 收起时只累计「值得提醒」的级别：info/ok 不打扰，
            # warn/err 才是用户需要知道「抽屉里有东西」的理由。
            if level == "warn":
                self.unread_warn += 1
                self.total_unread += 1
            elif level == "err":
                self.unread_err += 1
                self.total_unread += 1
            if self.total_unread:
                self._schedule_badge_refresh()
        return line

    def log_many(self, entries):
        """批量写入 [(message, level), ...]，合并成一次界面刷新。

        给「回放引擎把一批日志攒在队列里」的场景用：逐条 log() 在展开状态下
        会触发 N 次 insert + see(END)，几百条就会肉眼可见地卡。
        """
        new_lines = []
        for message, level in entries:
            level = level if level in LEVELS else "info"
            stamp = datetime.now().strftime("%H:%M:%S")
            line = self.buffer.append(stamp, level, message)
            new_lines.append((level, line))
            if not self.expanded:
                if level == "warn":
                    self.unread_warn += 1
                    self.total_unread += 1
                elif level == "err":
                    self.unread_err += 1
                    self.total_unread += 1
        if self.expanded:
            # 只有本次新增的行按级别过滤，历史行由 replay 负责
            visible = [line for level, line in new_lines if self._level_visible(level)]
            if visible:
                self._append_text_many(visible)
        elif self.total_unread:
            self._schedule_badge_refresh()

    def replay(self):
        """把缓冲按当前级别过滤重画一遍（展开、过滤条件变化时调用）。"""
        if not self.expanded:
            return
        lines = self.buffer.snapshot(self._visible_levels())
        self._replace_text_many(lines)

    # ---------------- 清空 ----------------

    def clear(self):
        """清空缓冲与展示区。

        清缓冲是必须的：只擦界面的话，下次展开 replay() 会把刚「清掉」的
        历史原样贴回来，用户会以为清空按钮没生效。
        """
        self.buffer.clear()
        self.unread_warn = 0
        self.unread_err = 0
        self.total_unread = 0
        self._replace_text_many([])
        self._refresh_badge()

    # ---------------- 徽标 ----------------

    def badge_text(self) -> str:
        """徽标文案；无未读时为空串。

        文案说明：
        - 有错误时是 `!3`（红色），纯警告时是 `!2`（橙色）；
        - 把「颜色 + 感叹号」也编码进文本，是因为只看颜色对色弱用户不可靠，
          而且状态栏/日志里复制文本时也能看出有东西没看。
        """
        if self.unread_err:
            return f"!{self.total_unread}"
        if self.unread_warn:
            return f"!{self.total_unread}"
        return ""

    def badge_color(self):
        """徽标颜色：有 err 用红，只有 warn 用橙。"""
        WC = self.core.WC
        return WC.RED if self.unread_err else WC.ORANGE

    def _schedule_badge_refresh(self):
        if self._badge_after is not None:
            return
        try:
            self._badge_after = self.after(BADGE_REFRESH_MS, self._flush_badge)
        except Exception:
            self._badge_after = None

    def _flush_badge(self):
        self._badge_after = None
        self._refresh_badge()

    def _refresh_badge(self):
        text = self.badge_text()
        try:
            if text:
                self.badge_lbl.config(text=text, fg=self.badge_color())
                # 包在切换按钮右侧；已显示时重复 pack 不会改变顺序
                if not self.badge_lbl.winfo_ismapped():
                    self.badge_lbl.pack(side=tk.LEFT, padx=(0, tokens.XS))
            else:
                self.badge_lbl.config(text="")
                self.badge_lbl.pack_forget()
        except Exception:
            pass

    def set_badge_state(self, warn: int = 0, err: int = 0):
        """直接设定未读计数（测试与「首帧就有历史错误」的场景用）。"""
        self.unread_warn = max(0, int(warn))
        self.unread_err = max(0, int(err))
        self.total_unread = self.unread_warn + self.unread_err
        self._refresh_badge()

    # ---------------- 级别过滤 ----------------

    def _level_visible(self, level) -> bool:
        var = self.levels.get(level)
        if var is None:
            return True
        try:
            return bool(var.get())
        except Exception:
            return True

    def _visible_levels(self):
        return [level for level in LEVELS if self._level_visible(level)]

    def apply_filters(self):
        """外部改了级别勾选后手动重画（trace 挂不上时的兜底入口）。"""
        self.replay()

    def set_min_level(self, level: str):
        """只保留某个级别及「更重」的级别（info < ok < warn < err）。

        页面想「静音低价值日志」时一行调用；比如扫描页只要 warn/err。
        """
        if level not in LEVELS:
            level = "info"
        keep = LEVELS[LEVELS.index(level):]
        for name, var in self.levels.items():
            try:
                var.set(1 if name in keep else 0)
            except Exception:
                pass
        self.replay()

    # ---------------- 文本区原语 ----------------

    def _append_text(self, line: str):
        try:
            self.text.config(state=tk.NORMAL)
            self.text.insert(tk.END, line + "\n")
            self.text.see(tk.END)
        finally:
            try:
                self.text.config(state=tk.DISABLED)
            except Exception:
                pass

    def _append_text_many(self, lines):
        if not lines:
            return
        try:
            self.text.config(state=tk.NORMAL)
            self.text.insert(tk.END, "\n".join(lines) + "\n")
            self.text.see(tk.END)
        finally:
            try:
                self.text.config(state=tk.DISABLED)
            except Exception:
                pass

    def _replace_text_many(self, lines):
        try:
            self.text.config(state=tk.NORMAL)
            self.text.delete("1.0", tk.END)
            if lines:
                self.text.insert(tk.END, "\n".join(lines) + "\n")
                self.text.see(tk.END)
        finally:
            try:
                self.text.config(state=tk.DISABLED)
            except Exception:
                pass

    # ---------------- 测试/诊断辅助 ----------------

    def rendered_text(self) -> str:
        """当前 Text 里的内容（只读快照）。"""
        try:
            return self.text.get("1.0", tk.END)
        except Exception:
            return ""

    def status_line(self) -> str:
        """一行摘要，便于把「抽屉状态」塞进状态栏或日志。"""
        parts = [f"已存 {len(self.buffer)} 行"]
        if self.buffer.dropped:
            parts.append(f"超上限丢弃 {self.buffer.dropped} 行")
        if self.unread_err:
            parts.append(f"{self.unread_err} 条错误未读")
        if self.unread_warn:
            parts.append(f"{self.unread_warn} 条警告未读")
        return "，".join(parts)