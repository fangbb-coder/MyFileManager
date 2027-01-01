"""文件夹同步 / 目录比较页 —— Beyond Compare 风格。

布局分区（对齐 Beyond Compare 经典结构）：
  区域 A  顶部工具栏：比较 / 重扫 / 展开折叠 / 显示全部·仅差异 / 同步
  区域 B  左右路径栏：左侧目录、右侧目录、浏览、交换左右
  区域 C  核心比较区：三栏对齐（左侧 / 状态 / 右侧），目录可展开折叠
  区域 D  底部统计栏：总数 / 相同 / 仅左 / 仅右 / 不同 / 错误
  区域 E  右键菜单：打开、打开目录、属性、内容比较、复制到左/右、删除、忽略、重比

后端：
  目录树比较 → dir_compare.compare_trees（递归树 + 子树差异计数）
  同步执行   → file_sync.SyncEngine（单向 / 双向、忽略规则、暂停停止）
"""

import os
import queue
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from dir_compare import (
    DirEntry, Status, STATUS_LABELS,
    compare_trees, compare_text_files, compare_binary_files, is_text_file,
)
from file_sync import SyncEngine
from fm_utils import copy_file
from ui.components.buttons import make_button
from ui.components.cards import Card, HintLabel
from ui.components.inputs import make_entry
from ui.theme import tokens

MODE_LABELS = [
    ("A → B（单向）", "a_to_b"),
    ("B → A（单向）", "b_to_a"),
    ("A ↔ B（双向）", "two_way"),
]

# 状态标签的视觉配色键（由 theme 决定具体色值）
STATUS_TAG = {
    Status.SAME: "st_same",
    Status.DIFFERENT: "st_diff",
    Status.ONLY_A: "st_only_a",
    Status.ONLY_B: "st_only_b",
    Status.ERROR: "st_error",
}


class FolderSyncPage(tk.Frame):
    def __init__(self, parent, core, log_fn, status_fn):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)
        self.core = core
        self.log_fn = log_fn
        self.status_fn = status_fn
        self.engine = None
        self.busy = False
        self._log_queue = queue.Queue()

        # 比较树状态
        self.tree_root = None          # dir_compare.DirEntry 根节点
        self.item_data = {}            # Treeview iid -> DirEntry
        self.ignored_paths = set()     # 用户手动忽略的相对路径
        self.syncing = False           # 同步执行中（区别于比较中）

        self._build()
        self.after(200, self._drain_logs)

    # =========================================================
    # 构建
    # =========================================================

    def _build(self):
        WC = self.core.WC

        self._build_toolbar()          # 区域 A
        self._build_path_bar()         # 区域 B
        self._build_sync_options()     # 同步参数（折叠在路径栏下）
        self._build_compare_area()     # 区域 C
        self._build_status_bar()       # 区域 D
        self._build_context_menu()     # 区域 E

        hint = HintLabel(
            self, self.core,
            "说明：先点「开始比较」查看差异（只读，不改任何文件），"
            "再按需「复制到左侧 / 复制到右侧」或切换同步模式后点「执行同步」。"
            "目录节点可展开；双击行打开所在目录。",
        )
        hint.pack(side=tk.BOTTOM, fill=tk.X, pady=(tokens.XS, 0))

    # ---------- 区域 A：顶部工具栏 ----------

    def _build_toolbar(self):
        WC = self.core.WC
        bar = tk.Frame(self, bg=WC.CARD, highlightthickness=1,
                       highlightbackground=WC.BORDER_LIGHT)
        bar.pack(fill=tk.X, pady=(0, tokens.SM))

        inner = tk.Frame(bar, bg=WC.CARD)
        inner.pack(fill=tk.X, padx=tokens.MD, pady=tokens.SM)

        self.compare_btn = make_button(
            inner, self.core, "开始比较", self._on_compare,
            kind="primary", padx=tokens.MD, pady=4)
        self.compare_btn.pack(side=tk.LEFT)

        self.rescan_btn = make_button(
            inner, self.core, "重新扫描", self._on_compare,
            kind="secondary", padx=tokens.MD, pady=4)
        self.rescan_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))

        make_button(
            inner, self.core, "展开全部", self._expand_all,
            kind="ghost", padx=tokens.MD, pady=4).pack(side=tk.LEFT, padx=(tokens.SM, 0))
        make_button(
            inner, self.core, "折叠全部", self._collapse_all,
            kind="ghost", padx=tokens.MD, pady=4).pack(side=tk.LEFT, padx=(tokens.SM, 0))

        # 显示全部文件 / 仅显示差异（互斥）
        self.show_mode_var = tk.StringVar(value="diff")
        tk.Radiobutton(
            inner, text="显示全部文件", variable=self.show_mode_var, value="all",
            command=self._on_show_mode_changed, bg=WC.CARD, fg=WC.TEXT,
            activebackground=WC.CARD, activeforeground=WC.TEXT,
            selectcolor=WC.CARD, font=tokens.FONT_SMALL,
            relief="flat", bd=0, highlightthickness=0,
        ).pack(side=tk.LEFT, padx=(tokens.LG, 0))
        tk.Radiobutton(
            inner, text="仅显示差异", variable=self.show_mode_var, value="diff",
            command=self._on_show_mode_changed, bg=WC.CARD, fg=WC.TEXT,
            activebackground=WC.CARD, activeforeground=WC.TEXT,
            selectcolor=WC.CARD, font=tokens.FONT_SMALL,
            relief="flat", bd=0, highlightthickness=0,
        ).pack(side=tk.LEFT, padx=(tokens.MD, 0))

        self.sync_btn = make_button(
            inner, self.core, "文件同步", self._on_start,
            kind="secondary", padx=tokens.MD, pady=4)
        self.sync_btn.pack(side=tk.RIGHT)

        # 过滤区（区域 A 右侧次级行）
        filt = tk.Frame(bar, bg=WC.CARD)
        filt.pack(fill=tk.X, padx=tokens.MD, pady=(0, tokens.SM))

        tk.Label(filt, text="差异类型", font=tokens.FONT_SMALL,
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT)
        self.status_filter_var = tk.StringVar(value="全部")
        ttk.Combobox(
            filt, textvariable=self.status_filter_var, state="readonly",
            values=["全部", "仅左侧", "仅右侧", "内容不同", "相同", "错误"],
            width=8, font=tokens.FONT_SMALL, style="WC.TCombobox",
        ).pack(side=tk.LEFT, padx=(tokens.XS, tokens.MD))

        tk.Label(filt, text="对象", font=tokens.FONT_SMALL,
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT)
        self.type_filter_var = tk.StringVar(value="全部")
        ttk.Combobox(
            filt, textvariable=self.type_filter_var, state="readonly",
            values=["全部", "仅文件", "仅目录"], width=7,
            font=tokens.FONT_SMALL, style="WC.TCombobox",
        ).pack(side=tk.LEFT, padx=(tokens.XS, tokens.MD))

        tk.Label(filt, text="名称", font=tokens.FONT_SMALL,
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT)
        self.name_filter_var = tk.StringVar()
        name_entry = make_entry(filt, self.core, self.name_filter_var, width=16)
        name_entry.pack(side=tk.LEFT, padx=(tokens.XS, tokens.MD), ipady=3)
        self.name_filter_var.trace_add("write", lambda *a: self._apply_filter())

        tk.Label(filt, text="排序", font=tokens.FONT_SMALL,
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT)
        self.sort_var = tk.StringVar(value="名称")
        ttk.Combobox(
            filt, textvariable=self.sort_var, state="readonly",
            values=["名称", "大小", "状态"], width=7,
            font=tokens.FONT_SMALL, style="WC.TCombobox",
        ).pack(side=tk.LEFT, padx=(tokens.XS, tokens.MD))
        self.sort_var.trace_add("write", lambda *a: self._apply_filter())

        tk.Label(filt, text="判定", font=tokens.FONT_SMALL,
                 bg=WC.CARD, fg=WC.TEXT2).pack(side=tk.LEFT)
        self.hash_compare_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            filt, text="按内容(MD5,准)", variable=self.hash_compare_var,
            command=self._on_compare, bg=WC.CARD, fg=WC.TEXT,
            activebackground=WC.CARD, activeforeground=WC.TEXT,
            selectcolor=WC.CARD, font=tokens.FONT_SMALL,
            relief="flat", bd=0, highlightthickness=0,
        ).pack(side=tk.LEFT, padx=(tokens.XS, 0))

    # ---------- 区域 B：左右路径栏 ----------

    def _build_path_bar(self):
        WC = self.core.WC
        card = Card(self, self.core, padding=tokens.SM)
        card.pack(fill=tk.X, pady=(0, tokens.SM))

        row = tk.Frame(card.body, bg=WC.CARD)
        row.pack(fill=tk.X)

        # 左侧
        tk.Label(row, text="左侧目录 A", font=tokens.FONT_SMALL,
                 bg=WC.CARD, fg=WC.TEXT2, width=10, anchor="w").pack(side=tk.LEFT)
        self.source_var = tk.StringVar(value="")
        make_entry(row, self.core, self.source_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, tokens.SM), ipady=4)
        make_button(row, self.core, "浏览...", self._browse_source,
                    kind="secondary", padx=tokens.MD, pady=4).pack(side=tk.LEFT)

        make_button(row, self.core, "⇄ 交换", self._on_swap_sides,
                    kind="ghost", padx=tokens.MD, pady=4).pack(side=tk.LEFT, padx=(tokens.MD, tokens.MD))

        # 右侧
        tk.Label(row, text="右侧目录 B", font=tokens.FONT_SMALL,
                 bg=WC.CARD, fg=WC.TEXT2, width=10, anchor="w").pack(side=tk.LEFT)
        self.target_var = tk.StringVar(value="")
        make_entry(row, self.core, self.target_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, tokens.SM), ipady=4)
        make_button(row, self.core, "浏览...", self._browse_target,
                    kind="secondary", padx=tokens.MD, pady=4).pack(side=tk.LEFT)

    # ---------- 同步参数 ----------

    def _build_sync_options(self):
        WC = self.core.WC
        card = Card(self, self.core, padding=tokens.SM)
        card.pack(fill=tk.X, pady=(0, tokens.SM))

        row = tk.Frame(card.body, bg=WC.CARD)
        row.pack(fill=tk.X)

        tk.Label(row, text="同步模式", font=tokens.FONT_SMALL,
                 bg=WC.CARD, fg=WC.TEXT2, width=10, anchor="w").pack(side=tk.LEFT)
        self.mode_var = tk.StringVar(value=MODE_LABELS[0][0])
        ttk.Combobox(
            row, textvariable=self.mode_var, state="readonly",
            values=[label for label, _v in MODE_LABELS],
            width=18, font=tokens.FONT_SMALL, style="WC.TCombobox",
        ).pack(side=tk.LEFT)

        tk.Label(row, text="忽略规则", font=tokens.FONT_SMALL,
                 bg=WC.CARD, fg=WC.TEXT2, width=8, anchor="e").pack(
            side=tk.LEFT, padx=(tokens.MD, tokens.SM))
        self.ignore_var = tk.StringVar(value="*.tmp, *.bak")
        make_entry(row, self.core, self.ignore_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, ipady=3)

        self.sync_delete_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            row, text="同步删除", variable=self.sync_delete_var,
            bg=WC.CARD, fg=WC.TEXT, activebackground=WC.CARD,
            activeforeground=WC.TEXT, selectcolor=WC.CARD,
            font=tokens.FONT_SMALL, relief="flat", bd=0, highlightthickness=0,
        ).pack(side=tk.LEFT, padx=(tokens.MD, 0))

        self.sync_progress = ttk.Progressbar(
            card.body, maximum=100, value=0, mode="determinate",
            style="WC.Horizontal.TProgressbar")
        self.sync_progress.pack(fill=tk.X, pady=(tokens.SM, 0))

        acts = tk.Frame(card.body, bg=WC.CARD)
        acts.pack(fill=tk.X, pady=(tokens.SM, 0))
        self.start_btn = make_button(acts, self.core, "执行同步", self._on_start,
                                     kind="primary", padx=tokens.MD, pady=4)
        self.start_btn.pack(side=tk.LEFT)
        self.pause_btn = make_button(acts, self.core, "暂停", self._on_pause,
                                     kind="secondary", padx=tokens.MD, pady=4)
        self.pause_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))
        self.pause_btn.config(state=tk.DISABLED)
        self.stop_btn = make_button(acts, self.core, "停止", self._on_stop,
                                    kind="secondary", padx=tokens.MD, pady=4)
        self.stop_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))
        self.stop_btn.config(state=tk.DISABLED)

        self.sync_status_lbl = tk.Label(
            acts, text="就绪", font=tokens.FONT_SMALL,
            bg=WC.CARD, fg=WC.TEXT2, anchor="w")
        self.sync_status_lbl.pack(side=tk.LEFT, padx=(tokens.MD, 0))

    # ---------- 区域 C：核心比较区 ----------

    def _build_compare_area(self):
        WC = self.core.WC
        card = Card(self, self.core, padding=tokens.SM)
        card.pack(fill=tk.BOTH, expand=True, pady=(0, tokens.SM))

        cols = ("left", "status", "right", "size_a", "size_b")
        self.diff_tree = ttk.Treeview(
            card.body, columns=cols, show="tree headings", height=12,
            style="WC.Treeview", selectmode="extended",
        )
        self.diff_tree.heading("#0", text="目录", anchor=tk.W)
        self.diff_tree.heading("left", text="左侧 A", anchor=tk.W)
        self.diff_tree.heading("status", text="状态", anchor=tk.CENTER)
        self.diff_tree.heading("right", text="右侧 B", anchor=tk.W)
        self.diff_tree.heading("size_a", text="A 大小", anchor=tk.E)
        self.diff_tree.heading("size_b", text="B 大小", anchor=tk.E)

        self.diff_tree.column("#0", width=200, anchor=tk.W, stretch=False)
        self.diff_tree.column("left", width=210, anchor=tk.W)
        self.diff_tree.column("status", width=80, anchor=tk.CENTER, stretch=False)
        self.diff_tree.column("right", width=210, anchor=tk.W)
        self.diff_tree.column("size_a", width=90, anchor=tk.E, stretch=False)
        self.diff_tree.column("size_b", width=90, anchor=tk.E, stretch=False)

        self._init_status_tags()

        scroll = ttk.Scrollbar(card.body, orient="vertical",
                               command=self.diff_tree.yview)
        self.diff_tree.configure(yscrollcommand=scroll.set)
        self.diff_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.diff_tree.bind("<Double-1>", self._on_double_click)
        self.diff_tree.bind("<Button-3>", self._on_right_click)

    def _init_status_tags(self):
        """给 Treeview 行设置状态配色标签。"""
        WC = self.core.WC
        try:
            self.diff_tree.tag_configure(STATUS_TAG[Status.SAME], foreground=WC.TEXT3)
            self.diff_tree.tag_configure(STATUS_TAG[Status.DIFFERENT],
                                         foreground=WC.ORANGE, font=("Microsoft YaHei UI", 9, "bold"))
            self.diff_tree.tag_configure(STATUS_TAG[Status.ONLY_A], foreground=WC.BLUE)
            self.diff_tree.tag_configure(STATUS_TAG[Status.ONLY_B], foreground=WC.SUCCESS)
            self.diff_tree.tag_configure(STATUS_TAG[Status.ERROR], foreground=WC.RED)
        except Exception:
            pass

    # ---------- 区域 D：底部统计栏 ----------

    def _build_status_bar(self):
        WC = self.core.WC
        bar = tk.Frame(self, bg=WC.CARD, highlightthickness=1,
                       highlightbackground=WC.BORDER_LIGHT)
        bar.pack(fill=tk.X, pady=(0, tokens.SM))

        inner = tk.Frame(bar, bg=WC.CARD)
        inner.pack(fill=tk.X, padx=tokens.MD, pady=tokens.SM)

        self.stat_labels = {}
        specs = [
            ("total", "总文件数"),
            ("same", "相同"),
            ("only_a", "仅左侧"),
            ("only_b", "仅右侧"),
            ("different", "内容不同"),
            ("errors", "错误"),
        ]
        for key, caption in specs:
            tk.Label(inner, text=caption, font=tokens.FONT_SMALL,
                     bg=WC.CARD, fg=WC.TEXT3).pack(side=tk.LEFT, padx=(0, tokens.XS))
            lbl = tk.Label(inner, text="0", font=("Microsoft YaHei UI", 10, "bold"),
                           bg=WC.CARD, fg=WC.TEXT)
            lbl.pack(side=tk.LEFT, padx=(0, tokens.MD))
            self.stat_labels[key] = lbl

        self.compare_status_lbl = tk.Label(
            inner, text="尚未比较", font=tokens.FONT_SMALL,
            bg=WC.CARD, fg=WC.TEXT2)
        self.compare_status_lbl.pack(side=tk.RIGHT)

    # ---------- 区域 E：右键菜单 ----------

    def _build_context_menu(self):
        WC = self.core.WC
        self.ctx_menu = tk.Menu(
            self, tearoff=0,
            bg=WC.CARD, fg=WC.TEXT, activebackground=WC.GREEN_LIGHT,
            activeforeground=WC.TEXT, relief="flat", borderwidth=1,
        )
        self.ctx_menu.add_command(label="打开文件", command=self._ctx_open_file)
        self.ctx_menu.add_command(label="打开所在目录", command=self._ctx_open_folder)
        self.ctx_menu.add_command(label="查看文件属性", command=self._ctx_show_props)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="比较文件内容", command=self._ctx_compare_content)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="复制到左侧", command=self._ctx_copy_to_left)
        self.ctx_menu.add_command(label="复制到右侧", command=self._ctx_copy_to_right)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="删除文件", command=self._ctx_delete)
        self.ctx_menu.add_command(label="忽略此文件", command=self._ctx_ignore)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="重新比较", command=self._on_compare)

    # =========================================================
    # 目录选择
    # =========================================================

    def _browse_source(self):
        self._browse(self.source_var, "选择左侧目录 A")

    def _browse_target(self):
        self._browse(self.target_var, "选择右侧目录 B")

    def _browse(self, var, title):
        initial = var.get().strip() or str(Path.home())
        path = filedialog.askdirectory(parent=self, title=title, initialdir=initial)
        if path:
            var.set(path)

    def _on_swap_sides(self):
        a, b = self.source_var.get(), self.target_var.get()
        self.source_var.set(b)
        self.target_var.set(a)
        if self.tree_root is not None:
            self._on_compare()

    # =========================================================
    # 比较
    # =========================================================

    def _validate_dirs(self):
        """校验左右目录，返回 (dir_a, dir_b) 或 None。"""
        dir_a = self.source_var.get().strip()
        dir_b = self.target_var.get().strip()
        if not dir_a or not os.path.isdir(dir_a):
            self.log_fn("[比较] 左侧目录 A 不存在或未选择", "warn")
            self.status_fn("请选择左侧目录 A")
            return None
        if not dir_b or not os.path.isdir(dir_b):
            self.log_fn("[比较] 右侧目录 B 不存在或未选择", "warn")
            self.status_fn("请选择右侧目录 B")
            return None
        a_abs = os.path.normcase(os.path.abspath(dir_a))
        b_abs = os.path.normcase(os.path.abspath(dir_b))
        if a_abs == b_abs:
            self.log_fn("[比较] 左右目录不能相同", "warn")
            return None
        try:
            if os.path.commonpath([a_abs, b_abs]) in (a_abs, b_abs):
                self.log_fn("[比较] 左右目录不能互相包含，否则比较结果无意义", "warn")
                return None
        except ValueError:
            pass
        return dir_a, dir_b

    def _on_compare(self):
        if self.busy:
            return
        dirs = self._validate_dirs()
        if not dirs:
            return
        dir_a, dir_b = dirs

        self.busy = True
        self._set_compare_controls(False)
        self.compare_status_lbl.config(text="正在比较...")
        self.status_fn("正在比较目录...", 0.0)
        self.log_fn(f"[比较] {dir_a}  ↔  {dir_b}", "info")

        threading.Thread(
            target=self._compare_worker,
            args=(dir_a, dir_b, self.ignore_var.get().strip() or None,
                  bool(self.hash_compare_var.get()), set(self.ignored_paths)),
            daemon=True,
        ).start()

    def _compare_worker(self, dir_a, dir_b, ignore, use_hash, ignored):
        root = None
        err = ""
        try:
            root = compare_trees(dir_a, dir_b, ignore_patterns=ignore,
                                 compute_hash=use_hash, ignored_paths=ignored)
        except Exception as exc:
            err = str(exc)
        self.after(0, self._on_compare_done, root, err)

    def _on_compare_done(self, root, err):
        self.busy = False
        self._set_compare_controls(True)
        if err:
            self.compare_status_lbl.config(text=f"比较失败: {err}")
            self.status_fn("比较失败")
            self.log_fn(f"[比较] 出错: {err}", "err")
            return
        self.tree_root = root
        self._rebuild_tree()
        self._update_stats()
        if root and root.error:
            self.log_fn(f"[比较] {root.error}", "warn")
        self.compare_status_lbl.config(text="比较完成")
        self.status_fn("目录比较完成", 1.0)

    def _set_compare_controls(self, enabled: bool):
        state = tk.NORMAL if enabled else tk.DISABLED
        for btn in (self.compare_btn, self.rescan_btn):
            try:
                btn.config(state=state)
            except Exception:
                pass

    # ---------- 树渲染 ----------

    def _on_show_mode_changed(self):
        self._rebuild_tree()

    def _apply_filter(self):
        """过滤 / 排序变化后重绘树。"""
        if self.tree_root is not None:
            self._rebuild_tree()

    def _status_filter_value(self):
        """状态过滤；返回 None 表示未指定。"""
        mapping = {
            "全部": None, "仅左侧": Status.ONLY_A, "仅右侧": Status.ONLY_B,
            "内容不同": Status.DIFFERENT, "相同": Status.SAME, "错误": Status.ERROR,
        }
        return mapping.get(self.status_filter_var.get())

    def _type_filter_value(self):
        return {"全部": None, "仅文件": "file", "仅目录": "dir"}.get(
            self.type_filter_var.get())

    def _node_passes(self, node: DirEntry, only_diff: bool) -> bool:
        """节点是否满足显示条件。

        三层判定，从粗到细：
          1. 显示模式：「仅显示差异」时相同文件一律不显示；
             但若用户显式把状态过滤设为「相同」，视为显式请求，覆盖显示模式。
          2. 类型过滤：仅文件 / 仅目录
          3. 名称关键字
        """
        want_status = self._status_filter_value()
        want_type = self._type_filter_value()
        name_kw = (self.name_filter_var.get() or "").strip().lower()

        # 1. 显示模式
        if only_diff and node.status == Status.SAME and want_status != Status.SAME:
            return False
        # 2. 类型过滤
        if want_type == "file" and node.is_dir:
            return False
        if want_type == "dir" and not node.is_dir:
            return False
        # 3. 状态过滤（显式指定时只显示该状态）
        if want_status is not None and node.status != want_status:
            return False
        # 4. 名称过滤
        if name_kw and name_kw not in node.name.lower():
            return False
        return True

    def _rebuild_tree(self):
        """按当前过滤 / 排序 / 显示模式重建 Treeview。"""
        for iid in self.diff_tree.get_children():
            self.diff_tree.delete(iid)
        self.item_data.clear()
        if self.tree_root is None:
            return

        only_diff = self.show_mode_var.get() == "diff"
        self._insert_children(self.tree_root, "", only_diff)

        # 默认展开顶层，其余保持折叠
        for iid in self.diff_tree.get_children(""):
            try:
                self.diff_tree.item(iid, open=True)
            except Exception:
                pass

    def _insert_children(self, parent_node: DirEntry, parent_iid: str,
                         only_diff: bool) -> bool:
        """插入子节点，返回该层是否有任何可见项。"""
        visible_any = False
        for child in self._sorted_children(parent_node):
            child_visible = self._insert_node(child, parent_iid, only_diff)
            if child_visible:
                visible_any = True
        return visible_any

    def _sorted_children(self, node: DirEntry):
        children = list(node.children)
        mode = self.sort_var.get()
        if mode == "大小":
            # 目录在前按名称，文件按大小降序
            children.sort(key=lambda c: (not c.is_dir,
                                         -max(c.size_a, c.size_b),
                                         c.name.lower()))
        elif mode == "状态":
            order = {Status.ONLY_A: 0, Status.ONLY_B: 1, Status.DIFFERENT: 2,
                     Status.ERROR: 3, Status.SAME: 4}
            children.sort(key=lambda c: (not c.is_dir, order.get(c.status, 9),
                                         c.name.lower()))
        else:
            children.sort(key=lambda c: (not c.is_dir, c.name.lower()))
        return children

    def _insert_node(self, node: DirEntry, parent_iid: str, only_diff: bool) -> bool:
        """插入单个节点及其子树，返回该节点是否应显示。"""
        passes = self._node_passes(node, only_diff)

        if node.is_dir:
            # 先建子节点，才能知道目录本身是否需要显示
            probe_iid = self.diff_tree.insert(
                parent_iid, "end", text=node.name, values=("", "", "", ""),
                tags=(STATUS_TAG.get(node.status, ""),))
            self.item_data[probe_iid] = node
            children_visible = self._insert_children(node, probe_iid, only_diff)
            keep = passes or children_visible
            if not keep:
                self.diff_tree.delete(probe_iid)
                self.item_data.pop(probe_iid, None)
                return False
            iid = probe_iid
            # 目录有差异时把差异数显示在状态列
            diff_n = node.diff_count()
            label = STATUS_LABELS.get(node.status, node.status)
            if diff_n:
                label = f"{label} ({diff_n})"
            self.diff_tree.set(iid, "status", label)
            self.diff_tree.set(iid, "left", node.name if node.path_a else "")
            self.diff_tree.set(iid, "right", node.name if node.path_b else "")
            try:
                self.diff_tree.item(iid, open=children_visible)
            except Exception:
                pass
            return True

        # 文件
        if not passes:
            return False

        iid = self.diff_tree.insert(
            parent_iid, "end", text="", values=(
                node.name if node.path_a else "",
                STATUS_LABELS.get(node.status, node.status),
                node.name if node.path_b else "",
                self.core.human_size(node.size_a) if node.path_a else "—",
                self.core.human_size(node.size_b) if node.path_b else "—",
            ), tags=(STATUS_TAG.get(node.status, ""),))
        self.item_data[iid] = node
        return True

    def _expand_all(self):
        for iid in self.diff_tree.get_children(""):
            self._set_open_recursive(iid, True)

    def _collapse_all(self):
        for iid in self.diff_tree.get_children(""):
            self._set_open_recursive(iid, False)

    def _set_open_recursive(self, iid: str, open_state: bool):
        try:
            self.diff_tree.item(iid, open=open_state)
        except Exception:
            return
        for child in self.diff_tree.get_children(iid):
            self._set_open_recursive(child, open_state)

    # ---------- 统计 ----------

    def _update_stats(self):
        counts = {k: 0 for k in ("total", "same", "only_a", "only_b", "different", "errors")}
        if self.tree_root is not None:
            for node in self.tree_root.walk():
                if node.is_dir or node.rel_path == "":
                    continue
                counts["total"] += 1
                if node.status == Status.SAME:
                    counts["same"] += 1
                elif node.status == Status.ONLY_A:
                    counts["only_a"] += 1
                elif node.status == Status.ONLY_B:
                    counts["only_b"] += 1
                elif node.status == Status.DIFFERENT:
                    counts["different"] += 1
                elif node.status == Status.ERROR:
                    counts["errors"] += 1
        for key, lbl in self.stat_labels.items():
            lbl.config(text=str(counts.get(key, 0)))

    # =========================================================
    # 选中项操作
    # =========================================================

    def _selected_nodes(self):
        nodes = []
        for iid in self.diff_tree.selection():
            node = self.item_data.get(iid)
            if node:
                nodes.append(node)
        return nodes

    def _context_node(self):
        """右键命中的节点（优先右键所在行，其次选中项）。"""
        try:
            iid = self.diff_tree.identify_row(self.diff_tree.winfo_pointery())
        except Exception:
            iid = ""
        node = self.item_data.get(iid) if iid else None
        if node:
            return node
        sel = self._selected_nodes()
        return sel[0] if sel else None

    def _on_right_click(self, event):
        iid = self.diff_tree.identify_row(event.y)
        if iid:
            if iid not in self.diff_tree.selection():
                self.diff_tree.selection_set(iid)
        node = self._context_node()
        if node is None:
            return
        has_both = bool(node.path_a and node.path_b)
        self.ctx_menu.entryconfigure("比较文件内容", state=tk.NORMAL if has_both else tk.DISABLED)
        self.ctx_menu.entryconfigure("复制到左侧", state=tk.NORMAL if node.path_b else tk.DISABLED)
        self.ctx_menu.entryconfigure("复制到右侧", state=tk.NORMAL if node.path_a else tk.DISABLED)
        self.ctx_menu.entryconfigure("删除文件", state=tk.NORMAL if (node.path_a or node.path_b) else tk.DISABLED)
        try:
            self.ctx_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.ctx_menu.grab_release()

    # ---------- 右键动作 ----------

    def _ctx_open_file(self):
        node = self._context_node()
        if not node:
            return
        path = node.path_a or node.path_b
        if not path or not os.path.isfile(path):
            self.log_fn("[操作] 该项不是文件，无法打开", "warn")
            return
        try:
            os.startfile(path)
        except OSError as exc:
            self.log_fn(f"[操作] 打开文件失败: {exc}", "err")

    def _ctx_open_folder(self):
        node = self._context_node()
        if not node:
            return
        path = node.path_a or node.path_b
        if not path:
            return
        folder = path if os.path.isdir(path) else os.path.dirname(path)
        try:
            os.startfile(folder)
        except OSError as exc:
            self.log_fn(f"[操作] 打开目录失败: {exc}", "err")

    def _ctx_show_props(self):
        node = self._context_node()
        if not node:
            return
        lines = [
            f"名称：{node.name}",
            f"相对路径：{node.rel_path or '(根)'}",
            f"类型：{'目录' if node.is_dir else '文件'}",
            f"状态：{STATUS_LABELS.get(node.status, node.status)}",
            f"左侧 A：{node.path_a or '—'}",
            f"右侧 B：{node.path_b or '—'}",
        ]
        if not node.is_dir:
            lines.append(f"A 大小：{self.core.human_size(node.size_a)}")
            lines.append(f"B 大小：{self.core.human_size(node.size_b)}")
            if node.mtime_a:
                lines.append(f"A 修改时间：{datetime.fromtimestamp(node.mtime_a)}")
            if node.mtime_b:
                lines.append(f"B 修改时间：{datetime.fromtimestamp(node.mtime_b)}")
        if node.error:
            lines.append(f"错误：{node.error}")
        messagebox.showinfo("文件属性", "\n".join(lines), parent=self)

    def _ctx_compare_content(self):
        node = self._context_node()
        if not node or not (node.path_a and node.path_b):
            self.log_fn("[比较内容] 需要两侧都有文件", "warn")
            return
        if not os.path.isfile(node.path_a) or not os.path.isfile(node.path_b):
            self.log_fn("[比较内容] 只能比较文件，不能比较目录", "warn")
            return
        if is_text_file(node.path_a) and is_text_file(node.path_b):
            result = compare_text_files(node.path_a, node.path_b)
            self._show_text_diff(node, result)
        else:
            result = compare_binary_files(node.path_a, node.path_b)
            self._show_binary_diff(node, result)

    def _show_text_diff(self, node, result):
        WC = self.core.WC
        dlg = tk.Toplevel(self)
        dlg.title(f"内容比较 — {node.name}")
        dlg.geometry("960x620")
        dlg.configure(bg=WC.BG)
        dlg.transient(self.winfo_toplevel())

        head = tk.Frame(dlg, bg=WC.BG)
        head.pack(fill=tk.X, padx=12, pady=(10, 4))
        tk.Label(head, text=f"新增 {result['added']} 行 / 删除 {result['removed']} 行",
                 font=("Microsoft YaHei UI", 11, "bold"),
                 bg=WC.BG, fg=WC.ORANGE if not result["identical"] else WC.GREEN,
                 ).pack(side=tk.LEFT)
        tk.Label(head, text=node.rel_path, font=tokens.FONT_SMALL,
                 bg=WC.BG, fg=WC.TEXT2).pack(side=tk.RIGHT)

        body = tk.Frame(dlg, bg=WC.BG)
        body.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))

        left = tk.Text(body, font=("Consolas", 9), wrap="none", bg=WC.CARD,
                       fg=WC.TEXT, insertbackground=WC.TEXT)
        right = tk.Text(body, font=("Consolas", 9), wrap="none", bg=WC.CARD,
                        fg=WC.TEXT, insertbackground=WC.TEXT)
        vs = ttk.Scrollbar(body, orient="vertical", command=lambda v=None: (
            left.yview_moveto(v) if v else None, right.yview_moveto(v) if v else None))
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        left.tag_configure("del", foreground=WC.RED)
        right.tag_configure("add", foreground=WC.GREEN)

        def _fill(widget, want_tag):
            for tag, text in result["lines"]:
                if tag == want_tag:
                    widget.insert(tk.END, text + "\n", tag)
                elif tag == "equal":
                    widget.insert(tk.END, text + "\n")

        _fill(left, "del")
        _fill(right, "add")

        if result["identical"]:
            tk.Label(body, text="两侧内容完全相同", font=tokens.FONT_SMALL,
                     bg=WC.BG, fg=WC.GREEN).pack(side=tk.TOP)

    def _show_binary_diff(self, node, result):
        if result.get("error"):
            messagebox.showerror("内容比较", f"读取失败：{result['error']}", parent=self)
            return
        if result["identical"]:
            messagebox.showinfo("内容比较", "两侧二进制内容完全相同。", parent=self)
            return
        text = (
            f"文件：{node.name}\n"
            f"首个差异字节偏移：{result['first_diff']}\n"
            f"不同字节数：{result['diff_bytes']:,}\n"
            f"文件总长度：{result['total']:,} 字节\n\n"
            "二进制文件不做逐行对比。"
        )
        messagebox.showinfo("内容比较", text, parent=self)

    def _ctx_copy_to_left(self):
        self._copy_selected(to_left=True)

    def _ctx_copy_to_right(self):
        self._copy_selected(to_left=False)

    def _copy_selected(self, to_left: bool):
        """把选中项复制到左侧(A)或右侧(B)。

        to_left=True  → 源取右侧(B)，目标为左侧(A)
        to_left=False → 源取左侧(A)，目标为右侧(B)
        """
        if self.busy:
            return
        nodes = self._selected_nodes()
        if not nodes:
            self.log_fn("[复制] 请先选择文件或目录", "warn")
            return
        dest_root = self.source_var.get().strip() if to_left else self.target_var.get().strip()
        if not os.path.isdir(dest_root):
            self.log_fn("[复制] 目标目录无效", "warn")
            return

        jobs = []
        for node in nodes:
            source = node.path_b if to_left else node.path_a
            if not source:
                continue
            dest = os.path.join(dest_root, node.rel_path.replace("/", os.sep))
            if os.path.isdir(source):
                jobs.append((source, dest, True))
            else:
                jobs.append((source, dest, False))

        if not jobs:
            self.log_fn("[复制] 所选项在该方向没有可复制的源", "warn")
            return

        existing = [d for _s, d, _isdir in jobs if os.path.exists(d)]
        if existing:
            if not messagebox.askyesno(
                "确认覆盖",
                f"目标中已存在 {len(existing)} 个同名项，复制将覆盖。\n"
                "目录会被合并（同名文件覆盖）。是否继续？",
                parent=self,
            ):
                return

        self.busy = True
        self._set_compare_controls(False)
        self.status_fn(f"正在复制 {len(jobs)} 项...", 0.0)
        threading.Thread(target=self._copy_worker, args=(jobs,), daemon=True).start()

    def _copy_worker(self, jobs):
        ok = fail = 0
        for source, dest, is_dir in jobs:
            if is_dir:
                if self._copy_dir(source, dest):
                    ok += 1
                else:
                    fail += 1
            else:
                if copy_file(source, dest, overwrite=True):
                    ok += 1
                else:
                    fail += 1
                    self._log_queue.put(f"[复制] 失败: {source} → {dest}")
        self.after(0, self._copy_done, ok, fail)

    def _copy_dir(self, src: str, dest: str) -> bool:
        """递归复制目录（合并已有目录，同名文件覆盖）。"""
        try:
            os.makedirs(dest, exist_ok=True)
            for name in os.listdir(src):
                s = os.path.join(src, name)
                d = os.path.join(dest, name)
                if os.path.isdir(s):
                    if not self._copy_dir(s, d):
                        return False
                elif not copy_file(s, d, overwrite=True):
                    return False
            return True
        except OSError as exc:
            self._log_queue.put(f"[复制] 目录复制失败: {src} → {dest}: {exc}")
            return False

    def _copy_done(self, ok, fail):
        self.busy = False
        self._set_compare_controls(True)
        self.log_fn(
            f"[复制] 完成: 成功 {ok} 项" + (f"，失败 {fail} 项" if fail else ""),
            "ok" if not fail else "warn")
        # 复制后自动重新比较，差异状态同步刷新
        self._on_compare()

    def _ctx_delete(self):
        """删除选中项（走引擎统一删除入口，默认回收站）。"""
        nodes = self._selected_nodes()
        if not nodes:
            return
        targets = []
        for node in nodes:
            path = node.path_a or node.path_b
            if path:
                targets.append((node, path))
        if not targets:
            return
        action = self.core.delete_action_text()
        if not messagebox.askyesno(
            "确认删除",
            f"将把 {len(targets)} 项{action}：\n"
            + "\n".join(f"· {n.name}" for n, _p in targets[:10])
            + ("\n…" if len(targets) > 10 else "")
            + "\n\n删除后会自动重新比较。是否继续？",
            parent=self,
        ):
            return

        stats = self.core.delete_paths([path for _node, path in targets])
        self.log_fn(
            f"[删除] 完成: 已{action} {stats['ok']} 项"
            + (f"，失败 {stats['errors']} 项" if stats["errors"] else "")
            + (f"，跳过(受保护) {stats['skipped']} 项" if stats["skipped"] else ""),
            "ok" if not stats["errors"] else "warn",
        )
        self._on_compare()

    def _ctx_ignore(self):
        """把选中项加入忽略列表并重新比较。"""
        nodes = self._selected_nodes()
        if not nodes:
            return
        added = 0
        for node in nodes:
            if node.rel_path and node.rel_path not in self.ignored_paths:
                self.ignored_paths.add(node.rel_path)
                added += 1
        if added:
            self.log_fn(f"[忽略] 已忽略 {added} 项，忽略规则: "
                        f"{', '.join(sorted(self.ignored_paths)[:5])}", "info")
            self._on_compare()
        else:
            self.log_fn("[忽略] 所选项已在忽略列表中", "info")

    def _on_double_click(self, event):
        iid = self.diff_tree.identify_row(event.y)
        node = self.item_data.get(iid)
        if not node:
            return
        path = node.path_a or node.path_b
        if not path:
            return
        folder = path if os.path.isdir(path) else os.path.dirname(path)
        try:
            os.startfile(folder)
        except OSError as exc:
            self.log_fn(f"[比较] 打开所在位置失败: {exc}", "err")

    # =========================================================
    # 同步执行
    # =========================================================

    def _mode_value(self):
        label = self.mode_var.get()
        for text, value in MODE_LABELS:
            if text == label:
                return value
        return "a_to_b"

    def _on_start(self):
        if self.busy:
            return
        dirs = self._validate_dirs()
        if not dirs:
            return
        source, target = dirs
        mode = self._mode_value()
        sync_delete = bool(self.sync_delete_var.get())
        ignore = self.ignore_var.get().strip() or None

        if sync_delete and mode != "two_way":
            delete_root = target if mode == "a_to_b" else source
            if not messagebox.askyesno(
                "确认同步删除",
                f"将把 {delete_root} 中源目录不存在的多余文件和空文件夹"
                f"{self.core.delete_action_text()}。\n\n"
                "含忽略文件、新文件或删除失败项的文件夹会保留，不会整目录强制删除。\n"
                "是否继续？",
                parent=self,
            ):
                return
        elif sync_delete:
            self.log_fn("[同步] 双向模式的“同步删除”只记录差异，不删除文件", "info")

        self.busy = True
        self.syncing = True
        self.start_btn.config(state=tk.DISABLED)
        self.pause_btn.config(state=tk.NORMAL, text="暂停")
        self.stop_btn.config(state=tk.NORMAL)
        self.sync_progress["value"] = 0
        self.sync_status_lbl.config(text="正在准备同步...")
        self.status_fn("同步中...", 0.0)

        self.engine = SyncEngine()
        self.engine.set_progress_callback(self._on_progress)
        self.engine.set_log_callback(self._on_engine_log)
        self.engine.set_delete_callback(self._recycle_for_sync)

        self.log_fn(f"[同步] 开始: A={source}, B={target} ({self.mode_var.get()}, "
                    f"{'同步删除' if sync_delete else '不删除'})", "info")
        threading.Thread(
            target=self._worker,
            args=(source, target, mode, sync_delete, ignore),
            daemon=True,
        ).start()

    def _recycle_for_sync(self, path, is_dir):
        """同步删除走引擎统一删除入口；失败时保留，不做永久删除回退。"""
        try:
            result = self.core.delete_path(path)
            if not result.get("ok"):
                self._log_queue.put(
                    f"[同步] 删除未成功，已保留: {path}: "
                    f"{result.get('reason') or '未知原因'}"
                )
            return bool(result.get("ok"))
        except Exception as exc:
            self._log_queue.put(f"[同步] 删除失败，已保留: {path}: {exc}")
            return False

    def _worker(self, source, target, mode, sync_delete, ignore):
        ok = False
        try:
            ok = self.engine.run_sync(
                source, target, sync_mode=mode,
                sync_delete=sync_delete, ignore_patterns=ignore,
            )
        except Exception as exc:
            self._log_queue.put(f"[同步] 出错: {exc}")
        finally:
            self.after(0, self._on_done, ok)

    def _on_progress(self, progress, current_file):
        try:
            self.after(0, self._apply_progress, progress, current_file)
        except Exception:
            pass

    def _apply_progress(self, progress, current_file):
        if not self.winfo_exists():
            return
        pct = max(0, min(100, int(progress or 0)))
        self.sync_progress["value"] = pct
        name = ""
        if current_file:
            name = os.path.basename(str(current_file).replace("\\", "/").rstrip("/"))
            if len(name) > 46:
                name = "…" + name[-45:]
        self.sync_status_lbl.config(text=f"同步中 {pct}%  {name}")
        self.status_fn("同步中...", pct / 100.0)

    def _on_engine_log(self, entry):
        self._log_queue.put(str(entry))

    def _drain_logs(self):
        try:
            while True:
                entry = self._log_queue.get_nowait()
                level = "err" if ("错误" in entry or "失败" in entry) else (
                    "warn" if ("警告" in entry or "冲突" in entry) else "info"
                )
                self.log_fn(entry, level)
        except queue.Empty:
            pass
        except Exception:
            pass
        try:
            self.after(200, self._drain_logs)
        except Exception:
            pass

    def _on_pause(self):
        if not self.busy or self.engine is None:
            return
        if self.engine.is_paused():
            self.engine.resume()
            self.pause_btn.config(text="暂停")
            self.sync_status_lbl.config(
                text=f"同步中 {int(self.sync_progress['value'])}%")
            self.status_fn("同步中...")
        else:
            self.engine.pause()
            self.pause_btn.config(text="继续")
            self.sync_status_lbl.config(text="已暂停")
            self.status_fn("同步已暂停")

    def _on_stop(self):
        if self.engine is not None:
            try:
                self.engine.stop()
            except Exception:
                pass
            self.log_fn("[同步] 已请求停止", "warn")

    def _on_done(self, ok):
        self.busy = False
        self.syncing = False
        self.start_btn.config(state=tk.NORMAL)
        self.pause_btn.config(state=tk.DISABLED, text="暂停")
        self.stop_btn.config(state=tk.DISABLED)
        if ok:
            self.sync_progress["value"] = 100
            self.sync_status_lbl.config(text="同步完成")
            self.status_fn("同步完成", 1.0)
            self.log_fn("[同步] 同步完成", "ok")
            self._on_compare()
        else:
            self.sync_status_lbl.config(text="同步已停止或失败")
            self.status_fn("同步已停止或失败")
            self.log_fn("[同步] 同步未完成（被停止或出错）", "warn")
