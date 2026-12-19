"""文件夹同步页：单向 / 双向同步、忽略规则、同步删除、进度与停止。

后端复用 file_sync.SyncEngine（移植自 MyFileManager）。
"""

import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from file_sync import SyncEngine
from fm_utils import copy_file
from ui.components.buttons import make_button
from ui.components.cards import Card, HintLabel, SectionTitle
from ui.components.inputs import make_entry
from ui.theme import tokens

MODE_LABELS = [
    ("A → B（单向）", "a_to_b"),
    ("B → A（单向）", "b_to_a"),
    ("A ↔ B（双向）", "two_way"),
]


class FolderSyncPage(tk.Frame):
    def __init__(self, parent, core, log_fn, status_fn):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)
        self.core = core
        self.log_fn = log_fn
        self.status_fn = status_fn
        self.engine = None
        self.busy = False
        self.diff_results = []
        self.diff_row_data = {}
        self.side_marks = {}
        self._log_queue = queue.Queue()

        self._build()
        self.after(200, self._drain_logs)

    # ---------- 构建 ----------

    def _build(self):
        WC = self.core.WC

        card = Card(self, self.core)
        card.pack(fill=tk.X, pady=(0, tokens.SM))

        # 源目录 A
        self.source_var = tk.StringVar(value="")
        self._path_row(card.body, "源文件夹 A", self.source_var, self._browse_source)

        # 目标目录 B
        self.target_var = tk.StringVar(value="")
        self._path_row(card.body, "目标文件夹 B", self.target_var, self._browse_target)

        # 选项行：模式 + 忽略规则 + 同步删除
        options = tk.Frame(card.body, bg=WC.CARD)
        options.pack(fill=tk.X)

        tk.Label(options, text="同步模式", font=tokens.FONT_BODY,
                 bg=WC.CARD, fg=WC.TEXT, width=12, anchor="w").pack(side=tk.LEFT)
        self.mode_var = tk.StringVar(value=MODE_LABELS[0][0])
        mode_combo = ttk.Combobox(
            options, textvariable=self.mode_var, state="readonly",
            values=[label for label, _value in MODE_LABELS],
            width=18, font=tokens.FONT_BODY, style="WC.TCombobox",
        )
        mode_combo.pack(side=tk.LEFT)

        tk.Label(options, text="忽略规则", font=tokens.FONT_BODY,
                 bg=WC.CARD, fg=WC.TEXT, width=10, anchor="e").pack(side=tk.LEFT, padx=(tokens.LG, tokens.SM))
        self.ignore_var = tk.StringVar(value="*.tmp, *.bak")
        make_entry(options, self.core, self.ignore_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, ipady=5)

        opts2 = tk.Frame(card.body, bg=WC.CARD)
        opts2.pack(fill=tk.X, pady=(tokens.XS, 0))
        self.sync_delete_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            opts2, text="同步删除（删除目标中多余的文件/文件夹）",
            variable=self.sync_delete_var,
            bg=WC.CARD, fg=WC.TEXT, activebackground=WC.CARD,
            activeforeground=WC.TEXT, selectcolor=WC.CARD,
            font=tokens.FONT_SMALL, relief="flat", bd=0, highlightthickness=0,
        ).pack(side=tk.LEFT)

        # 操作按钮
        actions = tk.Frame(self, bg=WC.BG)
        actions.pack(fill=tk.X, pady=(0, tokens.SM))

        self.start_btn = make_button(actions, self.core, "执行同步（按上方所选模式）",
                                     self._on_start, kind="primary", padx=tokens.LG, pady=5)
        self.start_btn.pack(side=tk.LEFT)

        self.pause_btn = make_button(actions, self.core, "暂停", self._on_pause,
                                     kind="secondary", padx=tokens.LG, pady=5)
        self.pause_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))
        self.pause_btn.config(state=tk.DISABLED)

        self.stop_btn = make_button(actions, self.core, "停止", self._on_stop,
                                    kind="secondary", padx=tokens.LG, pady=5)
        self.stop_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))
        self.stop_btn.config(state=tk.DISABLED)

        # 进度区：进度条 + 单行状态（节省纵向空间，保证下方比较表可见）
        progress_area = tk.Frame(self, bg=WC.BG)
        progress_area.pack(fill=tk.X, pady=(0, tokens.SM))

        self.progress_bar = ttk.Progressbar(
            progress_area, maximum=100, value=0, mode="determinate",
            style="WC.Horizontal.TProgressbar",
        )
        self.progress_bar.pack(fill=tk.X)

        status_row = tk.Frame(progress_area, bg=WC.BG)
        status_row.pack(fill=tk.X, pady=(tokens.XS, 0))

        self.progress_lbl = tk.Label(
            status_row, text="就绪", font=tokens.FONT_SMALL,
            bg=WC.BG, fg=WC.TEXT2, anchor="w",
        )
        self.progress_lbl.pack(side=tk.LEFT)

        self.current_lbl = tk.Label(
            status_row, text="", font=tokens.FONT_SMALL,
            bg=WC.BG, fg=WC.TEXT3, anchor="e",
        )
        self.current_lbl.pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(tokens.MD, 0))

        diff_actions = tk.Frame(self, bg=WC.BG)
        diff_actions.pack(fill=tk.X, pady=(tokens.XS, tokens.XS))
        self._build_diff_actions(diff_actions)

        hint = HintLabel(
            self, self.core,
            "说明：先点「比较两文件夹（只看不改）」查看差异，再按需选择「复制到左边/右边」"
            "或切换上方同步模式后点「执行同步」。单向同步会用源目录覆盖目标；"
            "双向同步取修改时间较新者；同步删除仅移入回收站，双向模式只记录差异。",
        )
        hint.pack(side=tk.BOTTOM, fill=tk.X, pady=(tokens.XS, 0))

        diff_card = Card(self, self.core, padding=tokens.SM)
        diff_card.pack(fill=tk.BOTH, expand=True, pady=(0, 0))
        cols = ("sel_a", "status", "path", "sel_b", "a_size", "b_size")
        self.diff_tree = ttk.Treeview(
            diff_card.body, columns=cols, show="headings", height=7,
            style="WC.Treeview", selectmode="extended",
        )
        self.diff_tree.heading("sel_a", text="A")
        self.diff_tree.heading("status", text="状态")
        self.diff_tree.heading("path", text="相对路径")
        self.diff_tree.heading("sel_b", text="B")
        self.diff_tree.heading("a_size", text="A 大小")
        self.diff_tree.heading("b_size", text="B 大小")
        self.diff_tree.column("sel_a", width=34, anchor=tk.CENTER, stretch=False)
        self.diff_tree.column("status", width=70, anchor=tk.CENTER, stretch=False)
        self.diff_tree.column("path", width=380, anchor=tk.W)
        self.diff_tree.column("sel_b", width=34, anchor=tk.CENTER, stretch=False)
        self.diff_tree.column("a_size", width=100, anchor=tk.E, stretch=False)
        self.diff_tree.column("b_size", width=100, anchor=tk.E, stretch=False)
        self.diff_tree.tag_configure("odd", background=WC.CARD)
        self.diff_tree.tag_configure("even", background=WC.CARD_ALT)
        diff_scroll = ttk.Scrollbar(
            diff_card.body, orient="vertical", command=self.diff_tree.yview,
        )
        self.diff_tree.configure(yscrollcommand=diff_scroll.set)
        self.diff_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        diff_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.diff_tree.bind("<Double-1>", self._open_diff_location)
        self.diff_tree.bind("<Button-1>", self._on_diff_click)

    def _build_diff_actions(self, diff_actions):
        WC = self.core.WC
        heading = tk.Frame(diff_actions, bg=WC.BG)
        heading.pack(fill=tk.X, pady=(0, tokens.XS))
        tk.Label(heading, text="目录比较", font=tokens.FONT_SECTION,
                 bg=WC.BG, fg=WC.TEXT).pack(side=tk.LEFT)
        self.diff_count_lbl = tk.Label(
            heading, text="尚未比较", font=tokens.FONT_SMALL,
            bg=WC.BG, fg=WC.TEXT2,
        )
        self.diff_count_lbl.pack(side=tk.RIGHT)

        controls = tk.Frame(diff_actions, bg=WC.BG)
        controls.pack(fill=tk.X)
        # ① 只看不改：仅比较两个文件夹，不做任何写操作
        self.compare_btn = make_button(
            controls, self.core, "比较两文件夹（只看不改）", self._on_compare_only,
            kind="primary", padx=tokens.MD, pady=4,
        )
        self.compare_btn.pack(side=tk.LEFT)
        # ③ 双侧复制：把所选行复制到右/左一侧
        self.copy_right_btn = make_button(
            controls, self.core, "复制到右边（A → B）",
            lambda: self._on_copy_to_side(to_right=True),
            kind="secondary", padx=tokens.MD, pady=4,
        )
        self.copy_right_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))
        self.copy_left_btn = make_button(
            controls, self.core, "复制到左边（B → A）",
            lambda: self._on_copy_to_side(to_right=False),
            kind="secondary", padx=tokens.MD, pady=4,
        )
        self.copy_left_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))
        # ④ 双侧标记：批量勾选 A / B 侧，或清除标记
        make_button(
            controls, self.core, "标记全部 A 侧", lambda: self._mark_all_side("a"),
            kind="ghost", padx=tokens.MD, pady=4,
        ).pack(side=tk.LEFT, padx=(tokens.SM, 0))
        make_button(
            controls, self.core, "标记全部 B 侧", lambda: self._mark_all_side("b"),
            kind="ghost", padx=tokens.MD, pady=4,
        ).pack(side=tk.LEFT, padx=(tokens.SM, 0))
        make_button(
            controls, self.core, "清除标记", self._clear_marks,
            kind="ghost", padx=tokens.MD, pady=4,
        ).pack(side=tk.LEFT, padx=(tokens.SM, 0))

        opts = tk.Frame(diff_actions, bg=WC.BG)
        opts.pack(fill=tk.X, pady=(tokens.XS, 0))
        self.only_diff_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            opts, text="仅显示差异", variable=self.only_diff_var,
            command=self._render_diff, bg=WC.BG, fg=WC.TEXT,
            activebackground=WC.BG, activeforeground=WC.TEXT, selectcolor=WC.BG,
            font=tokens.FONT_SMALL, relief="flat", bd=0, highlightthickness=0,
        ).pack(side=tk.LEFT)
        self.hash_compare_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            opts, text="按内容比对（MD5，较慢）", variable=self.hash_compare_var,
            command=self._on_refresh_diff, bg=WC.BG, fg=WC.TEXT,
            activebackground=WC.BG, activeforeground=WC.TEXT, selectcolor=WC.BG,
            font=tokens.FONT_SMALL, relief="flat", bd=0, highlightthickness=0,
        ).pack(side=tk.LEFT, padx=(tokens.LG, 0))
        tk.Label(
            opts, text="提示：双击行可打开所在目录；复制后差异状态会自动刷新。",
            font=tokens.FONT_SMALL, bg=WC.BG, fg=WC.TEXT3,
        ).pack(side=tk.RIGHT)

    def _path_row(self, parent, label, var, browse_cmd):
        WC = self.core.WC
        row = tk.Frame(parent, bg=WC.CARD)
        row.pack(fill=tk.X, pady=(0, tokens.XS))
        tk.Label(row, text=label, font=tokens.FONT_BODY,
                 bg=WC.CARD, fg=WC.TEXT, width=12, anchor="w").pack(side=tk.LEFT)
        make_entry(row, self.core, var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, tokens.SM), ipady=5)
        make_button(row, self.core, "浏览...", browse_cmd,
                    kind="secondary", padx=tokens.MD, pady=5).pack(side=tk.RIGHT)

    # ---------- 交互 ----------

    def _browse_source(self):
        self._browse(self.source_var, "选择源文件夹 A")

    def _browse_target(self):
        self._browse(self.target_var, "选择目标文件夹 B")

    def _browse(self, var, title):
        initial = var.get().strip() or str(Path.home())
        path = filedialog.askdirectory(parent=self, title=title, initialdir=initial)
        if path:
            var.set(path)

    def _mode_value(self):
        label = self.mode_var.get()
        for text, value in MODE_LABELS:
            if text == label:
                return value
        return "a_to_b"

    def _on_start(self):
        if self.busy:
            return
        source = self.source_var.get().strip()
        target = self.target_var.get().strip()
        if not source or not os.path.isdir(source):
            self.log_fn("[同步] 源文件夹 A 不存在或未选择", "warn")
            self.status_fn("请选择源文件夹 A")
            return
        if not target or not os.path.isdir(target):
            self.log_fn("[同步] 目标文件夹 B 不存在或未选择", "warn")
            self.status_fn("请选择目标文件夹 B")
            return
        if os.path.normcase(os.path.abspath(source)) == os.path.normcase(os.path.abspath(target)):
            self.log_fn("[同步] 源文件夹与目标文件夹不能相同", "warn")
            return
        source_abs = os.path.normcase(os.path.abspath(source))
        target_abs = os.path.normcase(os.path.abspath(target))
        try:
            if os.path.commonpath([source_abs, target_abs]) in (source_abs, target_abs):
                self.log_fn("[同步] 两个文件夹不能互相包含，以免递归复制或误删", "warn")
                return
        except ValueError:
            pass

        mode = self._mode_value()
        sync_delete = bool(self.sync_delete_var.get())
        ignore = self.ignore_var.get().strip() or None

        if sync_delete and mode != "two_way":
            delete_root = target if mode == "a_to_b" else source
            if not messagebox.askyesno(
                "确认同步删除",
                f"将把 {delete_root} 中源目录不存在的多余文件和空文件夹移入回收站。\n\n"
                "含忽略文件、新文件或删除失败项的文件夹会保留，不会整目录强制删除。\n"
                "是否继续？",
                parent=self,
            ):
                return
        elif sync_delete:
            self.log_fn("[同步] 双向模式的“同步删除”只记录差异，不删除文件", "info")

        self.busy = True
        self._set_controls_enabled(False)
        self.pause_btn.config(state=tk.NORMAL, text="暂停")
        self.stop_btn.config(state=tk.NORMAL)
        self.progress_bar["value"] = 0
        self.progress_lbl.config(text="正在准备同步...")
        self.current_lbl.config(text="")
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
        """同步删除只进回收站；失败时保留，不做永久删除回退。"""
        try:
            return bool(self.core.move_to_recycle_bin(path))
        except Exception as exc:
            self._log_queue.put(f"[同步] 移入回收站失败，已保留: {path}: {exc}")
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
        # worker 线程回调 → 切回主线程
        try:
            self.after(0, self._apply_progress, progress, current_file)
        except Exception:
            pass

    def _apply_progress(self, progress, current_file):
        if not self.winfo_exists():
            return
        pct = max(0, min(100, int(progress or 0)))
        self.progress_bar["value"] = pct
        self.progress_lbl.config(text=f"进度 {pct}%")
        name = ""
        if current_file:
            name = os.path.basename(str(current_file).replace("\\", "/").rstrip("/"))
            if len(name) > 46:
                name = "…" + name[-45:]
        self.current_lbl.config(text=name)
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
            self.progress_lbl.config(text=f"进度 {int(self.progress_bar['value'])}%")
            self.status_fn("同步中...")
        else:
            self.engine.pause()
            self.pause_btn.config(text="继续")
            self.progress_lbl.config(text="已暂停")
            self.status_fn("同步已暂停")

    def _on_compare_only(self):
        """只比较两个文件夹，不做任何写操作。"""
        self._run_compare()

    def _on_refresh_diff(self):
        """比较完成后自动刷新差异（复制/同步后调用）。"""
        self._run_compare()

    def _run_compare(self):
        if self.busy:
            return
        dir_a = self.source_var.get().strip()
        dir_b = self.target_var.get().strip()
        if not os.path.isdir(dir_a) or not os.path.isdir(dir_b):
            self.log_fn("[比较] 请先选择两个有效文件夹", "warn")
            return
        if os.path.normcase(os.path.abspath(dir_a)) == os.path.normcase(os.path.abspath(dir_b)):
            self.log_fn("[比较] 两个文件夹不能相同", "warn")
            return
        try:
            a_abs = os.path.normcase(os.path.abspath(dir_a))
            b_abs = os.path.normcase(os.path.abspath(dir_b))
            if os.path.commonpath([a_abs, b_abs]) in (a_abs, b_abs):
                self.log_fn("[比较] 两个文件夹不能互相包含", "warn")
                return
        except ValueError:
            pass

        self.busy = True
        self._set_controls_enabled(False)
        self.stop_btn.config(state=tk.NORMAL)
        self.diff_count_lbl.config(text="正在比较...")
        self.status_fn("正在比较目录...", 0.0)
        self.engine = SyncEngine()
        self.engine.set_log_callback(self._on_engine_log)
        threading.Thread(
            target=self._diff_worker,
            args=(dir_a, dir_b, self.ignore_var.get().strip() or None,
                  bool(self.hash_compare_var.get())),
            daemon=True,
        ).start()

    def _diff_worker(self, dir_a, dir_b, ignore, use_hash):
        result = []
        try:
            result = self.engine.compare_directories(
                dir_a, dir_b, ignore_patterns=ignore, compute_hash=use_hash,
            )
        except Exception as exc:
            self._log_queue.put(f"[比较] 出错: {exc}")
        finally:
            self.after(0, self._on_diff_done, result)

    def _on_diff_done(self, result):
        stopped = bool(self.engine and self.engine.is_stopped())
        self.busy = False
        self._set_controls_enabled(True)
        self.stop_btn.config(state=tk.DISABLED)
        self.diff_results = list(result or [])
        self._render_diff()
        if stopped:
            self.diff_count_lbl.config(text="比较已停止")
            self.status_fn("比较已停止")
        else:
            self.status_fn("目录比较完成", 1.0)
            self.log_fn(f"[比较] 完成，共 {len(self.diff_results)} 个文件", "ok")

    def _set_controls_enabled(self, enabled: bool):
        """统一开关所有操作按钮，避免忙碌态下仍能触发写操作。"""
        state = tk.NORMAL if enabled else tk.DISABLED
        for btn in (self.start_btn, self.compare_btn,
                    self.copy_right_btn, self.copy_left_btn):
            try:
                btn.config(state=state)
            except Exception:
                pass
        if enabled:
            try:
                self.pause_btn.config(state=tk.DISABLED, text="暂停")
            except Exception:
                pass

    def _render_diff(self):
        for iid in self.diff_tree.get_children():
            self.diff_tree.delete(iid)
        self.diff_row_data.clear()
        self.side_marks.clear()
        status_labels = {
            "same": "相同", "different": "不同", "only_a": "仅 A", "only_b": "仅 B",
        }
        visible = 0
        for item in self.diff_results:
            rel_path, status, path_a, path_b = item
            if self.only_diff_var.get() and status == "same":
                continue
            try:
                size_a = self.core.human_size(os.path.getsize(path_a)) if path_a else "—"
            except OSError:
                size_a = "—"
            try:
                size_b = self.core.human_size(os.path.getsize(path_b)) if path_b else "—"
            except OSError:
                size_b = "—"
            iid = self.diff_tree.insert(
                "", "end",
                values=("", status_labels.get(status, status), rel_path, "", size_a, size_b),
                tags=("even" if visible % 2 else "odd",),
            )
            self.diff_row_data[iid] = item
            self.side_marks[iid] = {"a": False, "b": False}
            visible += 1
        self.diff_count_lbl.config(text=f"显示 {visible} / {len(self.diff_results)} 项")

    def _on_diff_click(self, event):
        """点击 A / B 列头单元格切换该侧的勾选标记(类似 Beyond Compare)。"""
        if self.busy:
            return
        region = self.diff_tree.identify_region(event.x, event.y)
        if region != "cell":
            return
        column = self.diff_tree.identify_column(event.x)
        iid = self.diff_tree.identify_row(event.y)
        if not iid or column not in ("#1", "#4"):
            return
        side = "a" if column == "#1" else "b"
        item = self.diff_row_data.get(iid)
        if not item:
            return
        rel_path, _status, path_a, path_b = item
        # 该侧没有文件时不允许标记
        source = path_a if side == "a" else path_b
        if not source:
            return
        marks = self.side_marks.setdefault(iid, {"a": False, "b": False})
        marks[side] = not marks[side]
        self._update_mark_cells(iid)
        self._report_marks()

    def _update_mark_cells(self, iid):
        marks = self.side_marks.get(iid, {"a": False, "b": False})
        self.diff_tree.set(iid, "sel_a", "✓" if marks["a"] else "")
        self.diff_tree.set(iid, "sel_b", "✓" if marks["b"] else "")

    def _marked_rows(self, side):
        """返回某一侧被标记的 (rel_path, source_path) 列表。"""
        rows = []
        for iid, marks in self.side_marks.items():
            if not marks.get(side):
                continue
            item = self.diff_row_data.get(iid)
            if not item:
                continue
            rel_path, _status, path_a, path_b = item
            source = path_a if side == "a" else path_b
            if source:
                rows.append((rel_path, source))
        return rows

    def _on_select_all_diff(self):
        """选中当前可见的所有差异行。"""
        children = self.diff_tree.get_children()
        if not children:
            return
        self.diff_tree.selection_set(children)

    def _mark_all_side(self, side: str):
        """批量标记某一侧存在的所有文件。"""
        for iid, item in self.diff_row_data.items():
            _rel, _status, path_a, path_b = item
            source = path_a if side == "a" else path_b
            marks = self.side_marks.setdefault(iid, {"a": False, "b": False})
            marks[side] = bool(source)
            self._update_mark_cells(iid)
        self._report_marks()

    def _clear_marks(self):
        for iid in list(self.side_marks):
            self.side_marks[iid] = {"a": False, "b": False}
            self._update_mark_cells(iid)
        self._report_marks()

    def _report_marks(self):
        a_cnt = sum(1 for m in self.side_marks.values() if m.get("a"))
        b_cnt = sum(1 for m in self.side_marks.values() if m.get("b"))
        self.status_fn(f"已标记 {a_cnt} 个 A 侧 / {b_cnt} 个 B 侧文件")

    def _on_copy_to_side(self, to_right: bool):
        """把文件复制到右侧(B)或左侧(A)。

        to_right=True  → 以 A 侧文件为源，复制到 B
        to_right=False → 以 B 侧文件为源，复制到 A

        选源顺序：① 双侧勾选标记（点 A/B 列头单元格打勾）优先；
                  ② 没有标记时退回表格行选中（Ctrl/Shift 多选）。
        """
        if self.busy:
            return
        dir_a = self.source_var.get().strip()
        dir_b = self.target_var.get().strip()
        if not os.path.isdir(dir_a) or not os.path.isdir(dir_b):
            self.log_fn("[复制] 请先选择两个有效文件夹", "warn")
            return
        dest_root = dir_b if to_right else dir_a
        source_side = "a" if to_right else "b"

        marked = self._marked_rows(source_side)
        if marked:
            sources = marked
        else:
            sources = []
            for iid in self.diff_tree.selection():
                item = self.diff_row_data.get(iid)
                if not item:
                    continue
                rel_path, _status, path_a, path_b = item
                source = path_a if source_side == "a" else path_b
                if source:
                    sources.append((rel_path, source))

        jobs = []
        for rel_path, source in sources:
            if os.path.isfile(source):
                jobs.append((source, os.path.join(dest_root, rel_path)))
        if not jobs:
            side = "A 侧" if to_right else "B 侧"
            self.log_fn(f"[复制] 所选行在{side}没有可复制的文件", "warn")
            return
        if any(os.path.exists(dest) for _src, dest in jobs):
            if not messagebox.askyesno(
                "确认覆盖", "目标中已存在同名文件，复制将覆盖这些文件。是否继续？", parent=self,
            ):
                return

        self.busy = True
        self._set_controls_enabled(False)
        self.status_fn(f"正在复制 {len(jobs)} 个文件...", 0.0)
        threading.Thread(target=self._copy_diff_worker, args=(jobs,), daemon=True).start()

    def _copy_diff_worker(self, jobs):
        ok = fail = 0
        for source, dest in jobs:
            if copy_file(source, dest, overwrite=True):
                ok += 1
            else:
                fail += 1
                self._log_queue.put(f"[复制] 失败: {source} → {dest}")
        self.after(0, self._copy_diff_done, ok, fail)

    def _copy_diff_done(self, ok, fail):
        self.busy = False
        self._set_controls_enabled(True)
        self.log_fn(
            f"[复制] 完成: 成功 {ok} 个" + (f"，失败 {fail} 个" if fail else ""),
            "ok" if not fail else "warn",
        )
        # 复制后差异状态自动同步：重新比较并刷新表格
        self._run_compare()

    def _open_diff_location(self, event):
        iid = self.diff_tree.identify_row(event.y)
        item = self.diff_row_data.get(iid)
        if not item:
            return
        path = item[2] if item[2] and os.path.exists(item[2]) else item[3]
        if path and os.path.exists(path):
            try:
                os.startfile(os.path.dirname(path))
            except OSError as exc:
                self.log_fn(f"[比较] 打开所在位置失败: {exc}", "err")

    def _on_stop(self):
        if self.engine is not None:
            try:
                self.engine.stop()
            except Exception:
                pass
            self.log_fn("[同步] 已请求停止", "warn")

    def _on_done(self, ok):
        self.busy = False
        self._set_controls_enabled(True)
        self.stop_btn.config(state=tk.DISABLED)
        if ok:
            self.progress_bar["value"] = 100
            self.progress_lbl.config(text="同步完成")
            self.current_lbl.config(text="")
            self.status_fn("同步完成", 1.0)
            self.log_fn("[同步] 同步完成", "ok")
            self._on_refresh_diff()
        else:
            self.progress_lbl.config(text="同步已停止或失败")
            self.status_fn("同步已停止或失败")
            self.log_fn("[同步] 同步未完成（被停止或出错）", "warn")
