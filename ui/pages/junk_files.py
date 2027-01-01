"""ui/pages/junk_files.py —— 垃圾清理页实装(CleanerTab)

从 cleaner.py 搬迁的原「Tab 1」。页面自己持有控件与交互,业务逻辑仍全部
来自 engine 层(Scanner / Cleaner / prepare_clean_session / 统一删除入口),
本文件不做任何删除判定与文件操作策略。

无 tkinter 环境时 tk / ttk / messagebox 等名字来自 ui.components.legacy 的垫片,
与拆分前 cleaner.py 的 TK_AVAILABLE 降级行为一致(单测可在无 GUI 环境调用页面方法)。
"""

import os
import threading
import time
import traceback

from engine.cleaner import Cleaner
from engine.fs_ops import human_size, normalize_drive
from engine.scanner import Scanner
from engine.session import prepare_clean_session
from engine.targets import (
    CLEAN_TARGETS, Level, _SYSTEM_DRIVE, _logger, delete_action_text,
    get_delete_mode, load_whitelist, save_whitelist,
)
from engine.winapi import (
    create_restore_point, empty_recycle_bin, get_disk_usage, list_drives,
)
from ui.components.legacy import (
    Card, TK_AVAILABLE, _RB_CONFIRM_TIMEOUT, ask_typed_confirmation,
    get_recycle_bin_size, messagebox, scrolledtext, tk, ttk, wechat_button,
    wechat_optionmenu,
)
from ui.theme import palette


class CleanerTab:
    """Tab 1: 垃圾清理(原功能)"""
    def __init__(self, parent, log_fn, status_fn):
        self.parent = tk.Frame(parent, bg=palette.WC.BG)
        self.log = log_fn
        # UI 调整:任务进度条已统一在主窗口顶部,直接用主窗口的 set_status 即可
        # (不再在本 Tab 里包装同步顶部进度)
        self.set_status = status_fn
        self.busy = False
        self.scanner = None
        self.cleaner = None
        self.scan_results = {}
        self.check_vars = {}

        self._build()

    def _build(self):
        """顶层调度:把 UI 拆为三个子区域,各自由专门方法构建。

        task-fix-action-bar-hidden: pack 顺序至关重要。
        原 序:disk_card(TOP) -> list_card(TOP, expand=True) -> action_card(TOP)
        问题:list_card 先 pack 且 expand=True,会抢占全部剩余空间,
              导致后 pack 的 action_card 无空间渲染,扫描/清理按钮不可见。
        正确序:disk_card(TOP) -> action_card(BOTTOM) -> list_card(TOP, expand=True)
              顶部和底部固定区域先布局,list_card 再 expand 抢剩余中间空间,
              这是 tkinter pack 的经典模式。
        """
        self._build_disk_card()
        self._build_action_bar()
        self._build_targets_tree()
        # 初始
        self._refresh_disk()
        self._refresh_list()

    def _build_disk_card(self):
        """顶部:磁盘选择 + 磁盘信息 + 可清理总量。"""
        disk_card = Card(self.parent, padding=14)
        disk_card.pack(fill=tk.X, padx=0, pady=(0, 8))

        top = tk.Frame(disk_card.pad_frame, bg=palette.WC.CARD)
        top.pack(fill=tk.X)

        # 左:磁盘信息
        left = tk.Frame(top, bg=palette.WC.CARD)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # 磁盘选择行:默认系统盘,可选其他磁盘
        sel_row = tk.Frame(left, bg=palette.WC.CARD)
        sel_row.pack(fill=tk.X, pady=(0, 6))
        tk.Label(sel_row, text="目标磁盘", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.drive_var = tk.StringVar(value=_SYSTEM_DRIVE)
        self.drive_menu = wechat_optionmenu(
            sel_row, self.drive_var, list_drives(), width=6,
        )
        self.drive_menu.pack(side=tk.LEFT)
        # tk.OptionMenu 不会触发 <<OptionMenuVarChanged>> 虚拟事件(实测只走
        # StringVar 的 write trace),所以用 trace 监听变量变化。
        self._drive_trace = self.drive_var.trace_add(
            "write", lambda *a: self._on_drive_changed()
        )
        tk.Label(sel_row, text="系统级操作(组件存储/休眠/卷影)仅对系统盘生效",
                 font=("Microsoft YaHei UI", 8),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT3, anchor="w").pack(side=tk.LEFT, padx=(10, 0))

        self.disk_total_lbl = tk.Label(left, text="C 盘总容量: -",
                                       font=("Microsoft YaHei UI", 10),
                                       bg=palette.WC.CARD, fg=palette.WC.TEXT2, anchor=tk.W)
        self.disk_total_lbl.pack(anchor=tk.W)
        self.disk_used_lbl = tk.Label(left, text="已用 / 可用: -",
                                      font=("Microsoft YaHei UI", 10),
                                      bg=palette.WC.CARD, fg=palette.WC.TEXT2, anchor=tk.W)
        self.disk_used_lbl.pack(anchor=tk.W, pady=(2, 6))
        self.disk_bar = ttk.Progressbar(left, maximum=100, value=0, mode="determinate",
                                        style="palette.WC.Horizontal.TProgressbar")
        self.disk_bar.pack(fill=tk.X, pady=(0, 4))
        self.disk_percent_lbl = tk.Label(left, text="使用率: -",
                                         font=("Microsoft YaHei UI", 9),
                                         bg=palette.WC.CARD, fg=palette.WC.TEXT3, anchor=tk.W)
        self.disk_percent_lbl.pack(anchor=tk.W)

        # 右:可清理
        right = tk.Frame(top, bg=palette.WC.CARD, width=220)
        right.pack(side=tk.RIGHT, fill=tk.Y)
        tk.Label(right, text="可清理", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(anchor=tk.E)
        self.cleanable_lbl = tk.Label(right, text="0 B",
                                      font=("Microsoft YaHei UI", 22, "bold"),
                                      bg=palette.WC.CARD, fg=palette.WC.GREEN)
        self.cleanable_lbl.pack(anchor=tk.E)
        self.cleanable_files_lbl = tk.Label(right, text="0 个文件",
                                            font=("Microsoft YaHei UI", 9),
                                            bg=palette.WC.CARD, fg=palette.WC.TEXT3)
        self.cleanable_files_lbl.pack(anchor=tk.E)
        # UI 调整(task-ui-adjust):原右侧的"本次进度"卡片已移除,统一到
        # MainWindow 顶部的全局任务进度条(所有 Tab 共享),避免 CleanerTab 内
        # 与底部 status_bar 的 progress 重复。

    def _build_targets_tree(self):
        """中部:三档清理项树(可滚动卡片,带全选/反选/仅安全)。"""
        list_card = Card(self.parent, padding=8)
        list_card.pack(fill=tk.BOTH, expand=True, padx=0, pady=8)

        # 标题行
        title_row = tk.Frame(list_card.pad_frame, bg=palette.WC.CARD)
        title_row.pack(fill=tk.X, pady=(2, 6))
        tk.Label(title_row, text="清理项", font=("Microsoft YaHei UI", 11, "bold"),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT).pack(side=tk.LEFT)
        btn_row = tk.Frame(title_row, bg=palette.WC.CARD)
        btn_row.pack(side=tk.RIGHT)
        for label, cmd in [
            ("全选", self._select_all),
            ("反选", self._select_invert),
            ("仅安全", self._select_safe_only),
        ]:
            b = wechat_button(btn_row, label, cmd, kind="ghost",
                              font=("Microsoft YaHei UI", 9), padx=10, pady=3)
            b.pack(side=tk.LEFT, padx=2)

        # 列表容器
        list_frame = tk.Frame(list_card.pad_frame, bg=palette.WC.CARD)
        list_frame.pack(fill=tk.BOTH, expand=True)
        canvas = tk.Canvas(list_frame, bg=palette.WC.CARD, highlightthickness=0, borderwidth=0)
        scroll = ttk.Scrollbar(list_frame, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.list_inner = tk.Frame(canvas, bg=palette.WC.CARD)
        self._canvas_window = canvas.create_window((0, 0), window=self.list_inner, anchor="nw")
        self.list_inner.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        canvas.bind(
            "<Configure>",
            lambda e: canvas.itemconfigure(self._canvas_window, width=e.width)
        )
        def _on_mousewheel(event):
            canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
        canvas.bind_all("<MouseWheel>", _on_mousewheel)

    def _build_action_bar(self):
        """底部:操作区(扫描/刷新/白名单 + 选项 + 取消/清理)。

        task-fix-action-bar-hidden: 用 side=BOTTOM 从底部布局,
        确保不被 list_card(expand=True) 抢占空间。pack 顺序见 _build() 注释。
        """
        action_card = Card(self.parent, padding=14)
        action_card.pack(side=tk.BOTTOM, fill=tk.X, padx=0, pady=0)

        act_top = tk.Frame(action_card.pad_frame, bg=palette.WC.CARD)
        act_top.pack(fill=tk.X)

        # 第一行只放主要操作；第二行放清理选项，避免小窗口挤压按钮文字。
        left_act = tk.Frame(act_top, bg=palette.WC.CARD)
        left_act.pack(side=tk.LEFT)
        self.scan_btn = wechat_button(left_act, "扫描", self._on_scan, kind="primary")
        self.scan_btn.pack(side=tk.LEFT, padx=(0, 8))
        self.refresh_btn = wechat_button(left_act, "刷新磁盘", self._refresh_disk, kind="default")
        self.refresh_btn.pack(side=tk.LEFT, padx=(0, 8))
        self.wl_btn = wechat_button(left_act, "白名单", self._on_whitelist, kind="default")
        self.wl_btn.pack(side=tk.LEFT)

        right_act = tk.Frame(act_top, bg=palette.WC.CARD)
        right_act.pack(side=tk.RIGHT)
        self.cancel_btn = wechat_button(right_act, "取消", self._on_cancel, kind="default", state=tk.DISABLED)
        self.cancel_btn.pack(side=tk.RIGHT, padx=(8, 0))
        self.clean_btn = wechat_button(right_act, "一键清理", self._on_clean, kind="danger")
        self.clean_btn.pack(side=tk.RIGHT)

        options = tk.Frame(action_card.pad_frame, bg=palette.WC.CARD)
        options.pack(fill=tk.X, pady=(8, 0))
        self.create_restore_var = tk.IntVar(value=1)
        tk.Checkbutton(options, text="清理前创建还原点",
                       variable=self.create_restore_var,
                       bg=palette.WC.CARD, fg=palette.WC.TEXT,
                       activebackground=palette.WC.CARD, activeforeground=palette.WC.TEXT,
                       selectcolor=palette.WC.CARD,
                       font=("Microsoft YaHei UI", 9), relief="flat", bd=0
                       ).pack(side=tk.LEFT)
        self.empty_recycle_var = tk.IntVar(value=1)
        tk.Checkbutton(options, text="同时清空回收站",
                       variable=self.empty_recycle_var,
                       bg=palette.WC.CARD, fg=palette.WC.TEXT,
                       activebackground=palette.WC.CARD, activeforeground=palette.WC.TEXT,
                       selectcolor=palette.WC.CARD,
                       font=("Microsoft YaHei UI", 9), relief="flat", bd=0
                       ).pack(side=tk.LEFT, padx=(16, 0))

    def _selected_drive(self) -> str:
        """当前选中的目标磁盘(归一化为单字母)。"""
        return normalize_drive(self.drive_var.get())

    def _set_drive_enabled(self, enabled: bool):
        """扫描/清理期间锁死磁盘选择。

        不锁会有两个真实故障:
          1) 扫描进行中切盘 → 扫描线程还在写旧盘的结果,
             _scan_done 回来后把旧盘结果灌进新盘的界面
          2) 清理进行中切盘 → Cleaner 实例固化了旧盘,
             但回收站清空用的是界面上的新盘,盘符对不上
        """
        state = tk.NORMAL if enabled else tk.DISABLED
        try:
            self.drive_menu.config(state=state)
        except Exception:
            pass

    def _on_drive_changed(self, *_args):
        """切换目标磁盘:清空旧扫描结果,刷新磁盘信息。"""
        drive = self._selected_drive()
        if self.scan_results:
            self.log(f"[磁盘] 目标切换为 {drive} 盘,已清空上次扫描结果", "info")
            self.scan_results = {}
            self._refresh_list()
        self._update_cleanable_summary()
        self._refresh_disk()

    def _refresh_disk(self):
        drive = self._selected_drive()
        info = get_disk_usage(drive)
        if info.get("error") or not info.get("total"):
            # 磁盘不可读(未就绪/无权限):清空显示,避免残留上一个盘的数字
            self.disk_total_lbl.config(text=f"{drive} 盘: 不可用")
            self.disk_used_lbl.config(text="已用 / 可用: -")
            self.disk_bar["value"] = 0
            self.disk_percent_lbl.config(text="使用率: -", fg=palette.WC.TEXT3)
            self.set_status(f"{drive} 盘不可用")
            return
        self.disk_total_lbl.config(text=f"{drive} 盘总容量: {human_size(info['total'])}")
        self.disk_used_lbl.config(text=f"已用 {human_size(info['used'])} / 可用 {human_size(info['free'])}")
        pct = info["percent"]
        self.disk_bar["value"] = pct
        self.disk_percent_lbl.config(text=f"使用率: {pct:.1f}%", fg=palette.WC.RED if pct > 85 else (palette.WC.ORANGE if pct > 70 else palette.WC.TEXT3))
        self.set_status(f"磁盘就绪 {drive} 盘 {pct:.1f}%")

    def _render_target_row(self, parent, target, name_color, tag_text):
        """渲染单个清理项行(用于三档分组复用)。"""
        r = self.scan_results.get(target["id"], {})
        size = r.get("size", 0)
        files = r.get("files", 0)
        exists = r.get("exists", False)
        scanned = target["id"] in self.scan_results

        row = tk.Frame(parent, bg=palette.WC.CARD)
        row.pack(fill=tk.X, padx=2, pady=3)

        var = self.check_vars.get(target["id"])
        if var is None:
            var = tk.IntVar(value=1 if target["level"] in (Level.SAFE, Level.LOCAL) else 0)
            self.check_vars[target["id"]] = var
            var.trace_add("write", lambda *a: self._on_check_changed())
        chk = tk.Checkbutton(
            row, variable=var,
            bg=palette.WC.CARD, fg=palette.WC.TEXT,
            activebackground=palette.WC.CARD, activeforeground=palette.WC.TEXT,
            selectcolor=palette.WC.CARD, relief="flat", bd=0, highlightthickness=0
        )
        chk.pack(side=tk.LEFT, padx=(6, 4), pady=8)

        mid = tk.Frame(row, bg=palette.WC.CARD)
        mid.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, pady=8)
        display = target["name"] + (f"  {tag_text}" if tag_text else "")
        tk.Label(mid, text=display,
                 font=("Microsoft YaHei UI", 10, "bold"),
                 bg=palette.WC.CARD, fg=name_color, anchor=tk.W
                 ).pack(anchor=tk.W)
        tk.Label(mid, text=target["desc"],
                 font=("Microsoft YaHei UI", 8),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT3, anchor=tk.W, wraplength=480
                 ).pack(anchor=tk.W)

        right = tk.Frame(row, bg=palette.WC.CARD)
        right.pack(side=tk.RIGHT, padx=12, pady=8)
        if scanned and exists and size > 0:
            tk.Label(right, text=human_size(size),
                     font=("Microsoft YaHei UI", 12, "bold"),
                     bg=palette.WC.CARD, fg=palette.WC.GREEN
                     ).pack(anchor=tk.E)
            tk.Label(right, text=f"{files} 个文件",
                     font=("Microsoft YaHei UI", 8),
                     bg=palette.WC.CARD, fg=palette.WC.TEXT3
                     ).pack(anchor=tk.E)
        elif scanned:
            tk.Label(right, text="—", font=("Microsoft YaHei UI", 12),
                     bg=palette.WC.CARD, fg=palette.WC.TEXT3).pack(anchor=tk.E)
        else:
            tk.Label(right, text="未扫描", font=("Microsoft YaHei UI", 9),
                     bg=palette.WC.CARD, fg=palette.WC.TEXT3).pack(anchor=tk.E)

    def _render_section_header(self, parent, title, color, count, total_size, levels=()):
        """渲染分组标题(安全/本机优化/谨慎/高级),可带组内全选/反选按钮。"""
        hdr = tk.Frame(parent, bg=palette.WC.CARD)
        hdr.pack(fill=tk.X, padx=4, pady=(10, 4))
        size_str = f" · 已发现 {human_size(total_size)}" if total_size else ""
        tk.Label(hdr,
                 text=f"● {title} ({count} 项){size_str}",
                 font=("Microsoft YaHei UI", 9, "bold"),
                 bg=palette.WC.CARD, fg=color, anchor=tk.W
                 ).pack(side=tk.LEFT)
        if levels:
            self._add_group_buttons(hdr, levels)

    def _add_group_buttons(self, parent, levels):
        """在分组标题右侧加「全选 / 反选」,只作用于该分组。"""
        btn_row = tk.Frame(parent, bg=palette.WC.CARD)
        btn_row.pack(side=tk.RIGHT)
        wechat_button(
            btn_row, "全选", lambda: self._set_group_checked(levels, True),
            kind="ghost", font=("Microsoft YaHei UI", 8), padx=8, pady=2,
        ).pack(side=tk.LEFT, padx=2)
        wechat_button(
            btn_row, "反选", lambda: self._set_group_checked(levels, None),
            kind="ghost", font=("Microsoft YaHei UI", 8), padx=8, pady=2,
        ).pack(side=tk.LEFT, padx=2)

    def _group_target_ids(self, levels):
        """返回指定档位档的清理项 id 列表(levels 为 Level 集合)。"""
        wanted = {lv.value if hasattr(lv, "value") else str(lv) for lv in levels}
        return [t["id"] for t in CLEAN_TARGETS
                if (t.get("level").value if hasattr(t.get("level"), "value")
                    else str(t.get("level"))) in wanted]

    def _set_group_checked(self, levels, value):
        """组内全选(value=True)或反选(value=None)。"""
        for tid in self._group_target_ids(levels):
            var = self.check_vars.get(tid)
            if var is None:
                continue
            var.set(1 - var.get() if value is None else (1 if value else 0))

    def _refresh_list(self):
        """四档分组渲染:safe / local / caution / advanced,advanced 默认折叠。"""
        for w in self.list_inner.winfo_children():
            w.destroy()
        # 按 level 分桶
        buckets = {"safe": [], "local": [], "caution": [], "advanced": []}
        for t in CLEAN_TARGETS:
            buckets.setdefault(t.get("level", "safe"), []).append(t)
        # 计算每组已扫描大小
        def group_total(level_items):
            total = 0
            for t in level_items:
                r = self.scan_results.get(t["id"], {})
                total += r.get("size", 0)
            return total
        # ====== 一、安全组 ======
        safe_items = buckets["safe"]
        safe_total = group_total(safe_items)
        self._render_section_header(
            self.list_inner, "安全(默认勾选,放心清理)", palette.WC.GREEN,
            len(safe_items), safe_total, levels=(Level.SAFE,),
        )
        for t in safe_items:
            self._render_target_row(self.list_inner, t, palette.WC.TEXT, "")
        # ====== 一-2、本机优化组(通用缓存规则) ======
        local_items = buckets["local"]
        local_total = group_total(local_items)
        self._render_section_header(
            self.list_inner, "本机优化(通用缓存规则,默认勾选)", palette.WC.BLUE,
            len(local_items), local_total, levels=(Level.LOCAL,),
        )
        for t in local_items:
            self._render_target_row(self.list_inner, t, palette.WC.BLUE, "★ 优化")
        # ====== 二、谨慎组 ======
        caution_items = buckets["caution"]
        caution_total = group_total(caution_items)
        self._render_section_header(
            self.list_inner, "谨慎(默认不勾,可能影响加速或无法卸载旧更新)", palette.WC.ORANGE,
            len(caution_items), caution_total, levels=(Level.CAUTION,),
        )
        for t in caution_items:
            # 本机档案来源的项额外打标(可能同时是「谨慎」和「优化」)
            tag = "★ 优化 · ⚠ 谨慎" if t.get("source") == "machine" else "⚠ 谨慎"
            self._render_target_row(self.list_inner, t, palette.WC.ORANGE, tag)
        # ====== 三、高级组(折叠) ======
        advanced_items = buckets["advanced"]
        advanced_total = group_total(advanced_items)
        # 标题行带展开/收起按钮
        adv_hdr = tk.Frame(self.list_inner, bg=palette.WC.CARD)
        adv_hdr.pack(fill=tk.X, padx=4, pady=(10, 4))
        adv_title_color = palette.WC.RED
        self.adv_expanded = getattr(self, "adv_expanded", False)
        adv_arrow = "▼" if self.adv_expanded else "▶"
        adv_size_str = f" · 已发现 {human_size(advanced_total)}" if advanced_total else ""
        adv_title_lbl = tk.Label(
            adv_hdr,
            text=f"{adv_arrow} 高级({len(advanced_items)} 项 · 系统级操作,谨慎使用){adv_size_str}",
            font=("Microsoft YaHei UI", 9, "bold"),
            bg=palette.WC.CARD, fg=adv_title_color, anchor=tk.W, cursor="hand2",
        )
        adv_title_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self._add_group_buttons(adv_hdr, (Level.ADVANCED,))
        # 容器,根据状态 pack/forget
        self.adv_container = tk.Frame(self.list_inner, bg=palette.WC.CARD)
        for t in advanced_items:
            self._render_target_row(self.adv_container, t, palette.WC.RED, "▲ 高级")

        def _toggle_advanced(_evt=None):
            self.adv_expanded = not getattr(self, "adv_expanded", False)
            if self.adv_expanded:
                self.adv_container.pack(fill=tk.X, pady=(0, 6))
                adv_title_lbl.config(text=adv_title_lbl.cget("text").replace("▶", "▼", 1))
            else:
                self.adv_container.pack_forget()
                adv_title_lbl.config(text=adv_title_lbl.cget("text").replace("▼", "▶", 1))
        adv_title_lbl.bind("<Button-1>", _toggle_advanced)
        if self.adv_expanded:
            self.adv_container.pack(fill=tk.X, pady=(0, 6))

    def _select_all(self):
        for v in self.check_vars.values():
            v.set(1)

    def _select_invert(self):
        for v in self.check_vars.values():
            v.set(1 - v.get())

    def _select_safe_only(self):
        """仅安全 = 通用安全项 + 本机专属项(本机项都是实测过的可再生缓存)。"""
        for t in CLEAN_TARGETS:
            self.check_vars[t["id"]].set(1 if t["level"] in (Level.SAFE, Level.LOCAL) else 0)

    def _on_check_changed(self):
        """任一勾选状态变化 → 刷新可清理统计。"""
        try:
            self._update_cleanable_summary()
        except Exception:
            pass

    def _update_cleanable_summary(self):
        total = 0
        files = 0
        for tid, var in self.check_vars.items():
            if var.get():
                r = self.scan_results.get(tid, {})
                total += r.get("size", 0)
                files += r.get("files", 0)
        self.cleanable_lbl.config(text=human_size(total))
        self.cleanable_files_lbl.config(text=f"{files:,} 个文件")

    def _on_whitelist(self):
        """弹窗:配置白名单(扩展名 + 路径前缀)。"""
        wl = load_whitelist()
        dlg = tk.Toplevel(self.parent)
        dlg.title("清理白名单")
        dlg.geometry("640x520")
        dlg.configure(bg=palette.WC.BG)
        dlg.transient(self.parent.winfo_toplevel())

        # 顶部说明
        tk.Label(
            dlg, text="清理白名单",
            font=("Microsoft YaHei UI", 14, "bold"),
            bg=palette.WC.BG, fg=palette.WC.TEXT
        ).pack(anchor=tk.W, padx=16, pady=(14, 4))
        tk.Label(
            dlg, text="匹配的文件/路径,清理时会自动跳过(已在清理项中的文件)。\n"
                     "扩展名示例:.env,.key  |  路径示例:C:\\Users\\me\\projects",
            font=("Microsoft YaHei UI", 9),
            bg=palette.WC.BG, fg=palette.WC.TEXT2, justify=tk.LEFT
        ).pack(anchor=tk.W, padx=16)

        # 扩展名区
        ext_card = Card(dlg, padding=12)
        ext_card.pack(fill=tk.BOTH, expand=True, padx=16, pady=(12, 6))
        tk.Label(ext_card.pad_frame, text="扩展名 / 文件名(每行一个)",
                 font=("Microsoft YaHei UI", 10, "bold"),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT).pack(anchor=tk.W)
        ext_text = scrolledtext.ScrolledText(
            ext_card.pad_frame, height=8,
            font=("Consolas", 10), relief="flat", bd=1,
            bg=palette.CURRENT_THEME.LOG_BG, fg=palette.CURRENT_THEME.LOG_FG,
            highlightthickness=1, highlightbackground=palette.WC.BORDER,
        )
        ext_text.pack(fill=tk.BOTH, expand=True, pady=(6, 0))
        ext_text.insert("1.0", "\n".join(wl.get("extensions", [])))

        # 路径前缀区
        path_card = Card(dlg, padding=12)
        path_card.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 6))
        tk.Label(path_card.pad_frame, text="路径前缀(每行一个,绝对路径)",
                 font=("Microsoft YaHei UI", 10, "bold"),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT).pack(anchor=tk.W)
        path_text = scrolledtext.ScrolledText(
            path_card.pad_frame, height=5,
            font=("Consolas", 10), relief="flat", bd=1,
            bg=palette.CURRENT_THEME.LOG_BG, fg=palette.CURRENT_THEME.LOG_FG,
            highlightthickness=1, highlightbackground=palette.WC.BORDER,
        )
        path_text.pack(fill=tk.BOTH, expand=True, pady=(6, 0))
        path_text.insert("1.0", "\n".join(wl.get("path_prefixes", [])))

        # 按钮行
        btn_row = tk.Frame(dlg, bg=palette.WC.BG)
        btn_row.pack(fill=tk.X, padx=16, pady=14)
        def _save():
            exts = [e.strip() for e in ext_text.get("1.0", tk.END).splitlines() if e.strip()]
            paths = [p.strip() for p in path_text.get("1.0", tk.END).splitlines() if p.strip()]
            try:
                save_whitelist({"extensions": exts, "path_prefixes": paths})
                self.log(
                    f"[白名单] 已保存:{len(exts)} 个扩展名,{len(paths)} 个路径前缀", "ok"
                )
                dlg.destroy()
            except Exception as e:
                messagebox.showerror("错误", str(e), parent=dlg)
        wechat_button(btn_row, "取消", dlg.destroy, kind="default"
                      ).pack(side=tk.RIGHT, padx=(8, 0))
        wechat_button(btn_row, "保存", _save, kind="primary"
                      ).pack(side=tk.RIGHT)

    def _on_scan(self):
        if self.busy:
            self.log("上一次操作还没结束,稍等", "warn")
            return
        try:
            self.log("[按钮] 收到扫描请求", "info")
            self.busy = True
            self.scan_btn.config(state=tk.DISABLED)
            self.clean_btn.config(state=tk.DISABLED)
            self.cancel_btn.config(state=tk.NORMAL)
            self._set_drive_enabled(False)
            self._refresh_disk()
            drive = self._selected_drive()
            self.set_status(f"扫描 {drive} 盘中...", 0)
            self.scanner = Scanner(
                log_callback=lambda *a, **kw: self.log(a[0] if a else ""),
                progress_callback=lambda *a, **kw: self.set_status(
                    a[1] if len(a) > 1 else "", a[0] if a else 0
                ),
                drive=drive,
            )
            threading.Thread(target=self._scan_worker, daemon=True).start()
        except Exception as e:
            self.busy = False
            self.scan_btn.config(state=tk.NORMAL)
            self.clean_btn.config(state=tk.NORMAL)
            self.cancel_btn.config(state=tk.DISABLED)
            self._set_drive_enabled(True)
            self.log(f"启动扫描失败: {e}", "err")
            import traceback
            self.log(traceback.format_exc(), "err")

    def _scan_worker(self):
        try:
            self.scanner.scan_all()
        except Exception as e:
            self.log(f"扫描出错: {e}", "err")
            import traceback
            self.log(traceback.format_exc(), "err")
        finally:
            self.parent.after(0, self._scan_done)

    def _scan_done(self):
        # 防御:扫描期间目标盘被改过(理论上已由 _set_drive_enabled 锁住,
        # 但 UI 锁只是尽力而为),结果与当前盘不符时直接丢弃,别把旧盘结果
        # 灌进新盘界面。
        scanned_drive = getattr(self.scanner, "drive", None) if self.scanner else None
        current = self._selected_drive()
        if scanned_drive and normalize_drive(scanned_drive) != current:
            self.log(
                f"[磁盘] 扫描期间目标盘已从 {normalize_drive(scanned_drive)} 盘"
                f"切换到 {current} 盘,本次扫描结果已丢弃,请重新扫描",
                "warn",
            )
            self.scan_results = {}
        else:
            self.scan_results = self.scanner.results if self.scanner else {}
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.clean_btn.config(state=tk.NORMAL)
        self.cancel_btn.config(state=tk.DISABLED)
        self._set_drive_enabled(True)
        self.set_status("扫描完成", 1.0)
        self._refresh_list()
        self._update_cleanable_summary()
        self._refresh_disk()

    def _on_clean(self):
        if self.busy:
            return
        selected = [tid for tid, v in self.check_vars.items() if v.get()]
        if not selected:
            messagebox.showwarning("提示", "请先勾选要清理的项")
            return
        if not self.scan_results:
            if not messagebox.askyesno("未扫描", "还没扫描过,是否直接清理?"):
                return

        drive = self._selected_drive()
        # 会话装配:白名单加载、目标级筛选、高级项门禁、还原点全部在引擎里,
        # GUI 只负责把「用户勾选 / 逐项确认 / 汇总确认」这三步接进回调。
        session = prepare_clean_session(
            selected,
            drive=drive,
            policy=get_delete_mode(),
            ui_confirm=self._confirm_clean_session,
            confirm_advanced=self._confirm_advanced_targets,
            log=lambda msg, *a, **k: self.log(msg, "info"),
        )
        if not session.ok:
            if session.message and session.message != "用户取消":
                self.log(f"[中止] {session.message}", "warn")
                messagebox.showwarning("已中止", session.message)
            return

        self.busy = True
        self.scan_btn.config(state=tk.DISABLED)
        self.clean_btn.config(state=tk.DISABLED)
        self.cancel_btn.config(state=tk.NORMAL)
        self._set_drive_enabled(False)
        # 没有高级项时,「清理前创建还原点」勾选项才需要单独处理
        # (有高级项时 prepare_clean_session 已强制创建并要求成功)
        if self.create_restore_var.get() and not session.needs_restore_point:
            self.set_status("正在创建系统还原点...", 0)
            self.log("[备份] 创建系统还原点 ...", "info")
            if create_restore_point():
                self.log("  -> 还原点已创建", "ok")
            else:
                self.log("  -> 还原点创建失败(继续清理)", "warn")
        self.cleaner = Cleaner(
            log_callback=lambda *a, **kw: self.log(a[0] if a else ""),
            progress_callback=lambda *a, **kw: self.set_status(
                a[1] if len(a) > 1 else "", a[0] if a else 0
            ),
            whitelist=session.whitelist,
            drive=drive,
            policy=session.policy,
        )
        threading.Thread(target=self._clean_worker, args=(session.ids,), daemon=True).start()

    def _confirm_clean_session(self, session) -> bool:
        """会话装配的「汇总确认」回调:先告知被剔除的项,再列清理清单。"""
        grouped = {}
        for item in session.skipped:
            grouped.setdefault(item["reason"], []).append(item)
        drive = self._selected_drive()
        for reason, items in grouped.items():
            names = "、".join(i["name"] for i in items[:3])
            more = f"等 {len(items)} 个" if len(items) > 3 else ""
            if reason.startswith("需要管理员权限"):
                self.log(
                    f"[权限] 当前非管理员,已跳过 {len(items)} 个系统级操作: {names}{more}",
                    "warn",
                )
                messagebox.showwarning(
                    "需要管理员权限",
                    f"以下系统级操作需要管理员权限,本次将跳过:\n\n"
                    f"{names}{more}\n\n"
                    f"如需执行,请右键 exe 选择「以管理员身份运行」后重试。\n"
                    f"（其余用户级清理项不受影响。）",
                )
            elif reason.startswith("保守模式"):
                self.log(
                    f"[保护] 保护档案未加载,已禁用 {len(items)} 个高级项: {names}{more}",
                    "warn",
                )
                messagebox.showwarning(
                    "保守模式",
                    "未加载 machine_profile.py,本次不执行任何高级系统操作。\n\n"
                    f"已跳过: {names}{more}",
                )
            elif reason.startswith("系统级操作仅对"):
                self.log(
                    f"[磁盘] 目标为 {drive} 盘,已跳过 {len(items)} 个"
                    f"系统级操作(仅对系统盘生效)",
                    "warn",
                )

        targets = session.targets
        local = [t for t in targets if t["level"] == Level.LOCAL]
        caution = [t for t in targets if t["level"] == Level.CAUTION]
        advanced = [t for t in targets if t["level"] == Level.ADVANCED]
        total_freed = sum(self.scan_results.get(t["id"], {}).get("size", 0)
                          for t in targets)
        msg = f"将清理 {len(targets)} 个项目,预计可释放 {human_size(total_freed)}。\n\n"
        msg += f"目标磁盘: {drive} 盘\n"
        msg += f"删除方式: {delete_action_text(session.policy)}\n"
        if local:
            names = "、".join(t["name"] for t in local[:3])
            more = f"等 {len(local)} 个" if len(local) > 3 else ""
            msg += f"★ 包含本机优化项(通用缓存规则): {names}{more}\n"
        if caution:
            names = "、".join(t["name"] for t in caution[:3])
            more = f"等 {len(caution)} 个" if len(caution) > 3 else ""
            msg += f"⚠ 包含谨慎项: {names}{more}\n"
        if advanced:
            names = "、".join(t["name"] for t in advanced[:3])
            more = f"等 {len(advanced)} 个" if len(advanced) > 3 else ""
            msg += f"▲ 包含高级系统操作: {names}{more}\n"
        msg += "\n是否继续?"
        return messagebox.askyesno("确认清理", msg)

    def _confirm_advanced_targets(self, advanced_targets) -> bool:
        """高级项逐项强确认(会话装配回调),并确认还原点承诺。"""
        for t in advanced_targets:
            if not self._confirm_advanced_target(t):
                self.log(f"[取消] 用户在高级项 {t['name']} 二次确认时取消", "warn")
                return False
        return self._ensure_restore_point_before_advanced(advanced_targets)

    def _confirm_advanced_target(self, target) -> bool:
        """高级项二次确认。返回 True 表示用户确认继续。"""
        tid = target["id"]
        # 专项告警
        if tid == "hibernation_disable":
            return messagebox.askyesno(
                "确认:关闭休眠",
                "即将执行 `powercfg /h off` 关闭休眠功能。\n\n"
                "• 释放 hiberfil.sys(可达内存大小,4-16 GB)\n"
                "• 关闭后无法进入休眠状态(笔记本合盖可能直接关机)\n"
                "• 快速启动仍可使用\n"
                "• 需重启才能重新启用休眠\n\n"
                "是否继续?",
            )
        if tid == "vss_shadow_cleanup":
            return messagebox.askyesno(
                "确认:删除卷影副本",
                "即将执行 `vssadmin delete shadows /for=C: /oldest /quiet`。\n\n"
                "• 删除 C 盘最旧的卷影副本(系统还原点)\n"
                "• 会大幅释放空间,但**会丢失可恢复的系统还原点**\n"
                "• 已通过创建新还原点做了补救(若该步骤成功)\n\n"
                "是否继续?",
            )
        # 默认高级项:要求输入 DELETE 确认
        return ask_typed_confirmation(
            self.parent,
            title=f"确认:{target['name']}",
            prompt=(
                f"目标:{target['name']}\n"
                f"详情:{target['desc']}\n\n"
                f"如确认执行,请在下方输入 DELETE(大写)以继续:"
            ),
            expected="DELETE",
        )

    def _ensure_restore_point_before_advanced(self, advanced_targets) -> bool:
        """高级项前的还原点硬约束:已勾选自动创建则信任;否则强制确认。"""
        if self.create_restore_var.get():
            return True
        # 没勾选「清理前创建还原点」,但要执行高级项 → 二次确认
        names = "、".join(t["name"] for t in advanced_targets[:3])
        more = f"等 {len(advanced_targets)} 个" if len(advanced_targets) > 3 else ""
        return messagebox.askyesno(
            "强烈建议先建还原点",
            f"即将执行的高级操作( {names}{more} )风险较高。\n\n"
            f"你尚未勾选「清理前创建还原点」。\n"
            f"继续操作前是否同意自动创建一次还原点?\n\n"
            f"选「否」将中止本次清理。",
        )

    def _clean_worker(self, selected):
        self._clean_start_ts = time.time()
        try:
            result = self.cleaner.clean_all(selected)
            # UX 改进:明确的错误反馈 — "X 个文件无法访问,已跳过"
            errors = result.get("errors", 0)
            skipped = result.get("skipped", 0)
            if errors:
                self.log(
                    f"⚠ {errors} 个文件无法访问,已跳过(权限不足或被占用)", "warn",
                )
            if skipped:
                self.log(f"  其中 {skipped} 个命中白名单已跳过", "info")

            # UX 改进:回收站二次确认(显示体积)
            if self.empty_recycle_var.get():
                drive = self._selected_drive()
                rb_size = get_recycle_bin_size(drive)
                size_str = human_size(rb_size) if rb_size else "未知"
                self.log(
                    f"[回收站] {drive} 盘当前占用 {size_str},准备清空 ...", "info",
                )
                if self._request_recycle_empty(rb_size):
                    self.log("  -> 回收站已清空", "ok")
                else:
                    self.log("  -> 回收站未清空(用户取消 / 清空失败 / 等待确认超时)", "warn")

            elapsed = time.time() - self._clean_start_ts
            self._clean_result = dict(result or {})
            recycled = int((result or {}).get("recycled", 0) or 0)
            if recycled:
                self.log(
                    f"🎉 清理完成!已移入回收站 {result['removed']} 个文件"
                    f"(约 {human_size(recycled)}),请清空回收站以真正释放空间 "
                    f"(用时 {elapsed:.1f}s)",
                    "ok",
                )
            else:
                self.log(
                    f"🎉 清理完成!共释放 {human_size(result['freed'])},"
                    f"删除 {result['removed']} 个文件 (用时 {elapsed:.1f}s)",
                    "ok",
                )
        except Exception as e:
            self.log(f"清理出错: {e}", "err")
        finally:
            self.parent.after(0, self._clean_done)

    def _request_recycle_empty(self, rb_size: int) -> bool:
        """同步等主线程做完「清空回收站」确认,返回是否已清空。

        P0 死锁修复:
          1) **先**创建事件对象再 after(0, ...)。原来的顺序是反的,
             主线程若在 after 回调里就执行到 set(),此时 _rb_event 还没赋值,
             后台线程随后创建并 wait 一个永远不会被 set 的事件 —— 永久阻塞。
          2) 等待必须带超时。弹窗因窗口销毁 / 模态嵌套没跑完时,
             后台线程也要能退出,保证 finally 里的 _clean_done 一定执行。
        """
        event = threading.Event()
        self._rb_event = event
        self._rb_success = False
        try:
            self.parent.after(0, lambda: self._confirm_and_empty_recycle(rb_size))
        except Exception as e:
            _logger.warning("调度回收站确认弹窗失败: %s", e)
            return False
        if not event.wait(_RB_CONFIRM_TIMEOUT):
            _logger.warning("等待回收站确认超时(%.0fs),本次跳过清空",
                            _RB_CONFIRM_TIMEOUT)
            return False
        return bool(getattr(self, "_rb_success", False))

    def _confirm_and_empty_recycle(self, rb_size: int):
        """UX:清空回收站前二次确认,显示体积。"""
        size_str = human_size(rb_size) if rb_size else "未知体积"
        drive = self._selected_drive()
        try:
            ok = messagebox.askyesno(
                "确认:清空回收站",
                f"即将清空 {drive} 盘回收站,当前占用 {size_str}。\n\n"
                f"清空后将无法从回收站恢复。\n\n是否继续?",
            )
            if ok:
                self._rb_success = bool(empty_recycle_bin(drive))
            else:
                self.log("[回收站] 用户取消", "info")
                self._rb_success = False
        except Exception as e:
            _logger.warning("清空回收站确认异常: %s", e)
            self._rb_success = False
        finally:
            ev = getattr(self, "_rb_event", None)
            if ev is not None:
                ev.set()

    def _clean_done(self):
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.clean_btn.config(state=tk.NORMAL)
        self.cancel_btn.config(state=tk.DISABLED)
        self._set_drive_enabled(True)
        self.set_status("清理完成", 1.0)
        self.scan_results = {}
        self._refresh_list()
        self._refresh_disk()
        self._update_cleanable_summary()
        recycled = int((getattr(self, "_clean_result", {}) or {}).get("recycled", 0) or 0)
        if recycled:
            messagebox.showinfo(
                "完成",
                f"清理完成!文件已移入回收站(约 {human_size(recycled)}),"
                "请清空回收站以真正释放磁盘空间。\n\n"
                "建议重启浏览器使缓存完全生效。",
            )
        else:
            messagebox.showinfo(
                "完成", "清理完成!建议重启浏览器使缓存完全生效。",
            )

    def _on_cancel(self):
        if self.scanner:
            self.scanner.cancel()
        if self.cleaner:
            self.cleaner.cancel()
        self.log("已请求取消,请稍候...", "warn")



if TK_AVAILABLE:
    class JunkFilesPage(tk.Frame):
        """页面栈入口:包装 CleanerTab,构造签名与旧 ui/pages 版本一致。"""

        def __init__(self, parent, core, log_fn, status_fn):
            super().__init__(parent, bg=palette.WC.BG)
            self.core = core
            self.tab = CleanerTab(self, log_fn, status_fn)
            self.tab.parent.pack(fill=tk.BOTH, expand=True)

        def start_scan(self):
            """供概览页调用;扫描中重复点击由页面自身 busy 标记拦截。"""
            self.tab._on_scan()
else:  # pragma: no cover - 无 tkinter 环境
    class JunkFilesPage:
        """无 tkinter 时的占位:导入不炸,构造即报错。"""

        def __init__(self, *_args, **_kwargs):
            raise RuntimeError("当前环境没有 tkinter,GUI 页面不可用")
