"""相同文件比对页：比较两个文件夹中内容相同的文件（大小预筛 + MD5）。

后端复用 file_sync.SyncEngine.find_same_files（移植自 MyFileManager）。
"""

import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from file_sync import SyncEngine
from ui.components.buttons import make_button
from ui.components.cards import Card, HintLabel, SectionTitle
from ui.components.inputs import make_entry
from ui.theme import tokens


class FindSamePage(tk.Frame):
    def __init__(self, parent, core, log_fn, status_fn):
        WC = core.WC
        super().__init__(parent, bg=WC.BG)
        self.core = core
        self.log_fn = log_fn
        self.status_fn = status_fn
        self.engine = None
        self.busy = False
        self.results = []
        self._log_queue = queue.Queue()

        self._build()
        self.after(200, self._drain_logs)

    # ---------- 构建 ----------

    def _build(self):
        WC = self.core.WC

        SectionTitle(self, self.core, "比对目录").pack(fill=tk.X)
        card = Card(self, self.core)
        card.pack(fill=tk.X, pady=(tokens.SM, tokens.MD))

        self.dir_a_var = tk.StringVar(value="")
        self._path_row(card.body, "文件夹 A", self.dir_a_var, self._browse_a)
        self.dir_b_var = tk.StringVar(value="")
        self._path_row(card.body, "文件夹 B", self.dir_b_var, self._browse_b)

        opts = tk.Frame(card.body, bg=WC.CARD)
        opts.pack(fill=tk.X)
        tk.Label(opts, text="忽略规则", font=tokens.FONT_BODY,
                 bg=WC.CARD, fg=WC.TEXT, width=12, anchor="w").pack(side=tk.LEFT)
        self.ignore_var = tk.StringVar(value="*.tmp, *.bak")
        make_entry(opts, self.core, self.ignore_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, ipady=5)

        actions = tk.Frame(self, bg=WC.BG)
        actions.pack(fill=tk.X, pady=(0, tokens.MD))

        self.start_btn = make_button(actions, self.core, "查找相同文件", self._on_start,
                                     kind="primary", padx=tokens.LG, pady=6)
        self.start_btn.pack(side=tk.LEFT)

        self.stop_btn = make_button(actions, self.core, "停止", self._on_stop,
                                    kind="secondary", padx=tokens.LG, pady=6)
        self.stop_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))
        self.stop_btn.config(state=tk.DISABLED)

        self.delete_btn = make_button(actions, self.core, "删除选中行（两侧）", self._on_delete,
                                      kind="secondary", padx=tokens.MD, pady=6)
        self.delete_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))

        self.clear_btn = make_button(actions, self.core, "清空结果", self._on_clear,
                                     kind="ghost", padx=tokens.MD, pady=6)
        self.clear_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))

        self.count_lbl = tk.Label(actions, text="尚未比对", font=tokens.FONT_SMALL,
                                  bg=WC.BG, fg=WC.TEXT2)
        self.count_lbl.pack(side=tk.RIGHT)

        hint = HintLabel(
            self, self.core,
            "说明：基于文件内容（大小 + MD5）比对，与文件名无关；"
            f"删除将{self.core.delete_action_text()}（删除策略见「设置 → 删除方式」）。",
        )
        hint.pack(side=tk.BOTTOM, fill=tk.X, pady=(tokens.SM, 0))

        # 结果表
        result_card = Card(self, self.core, padding=tokens.SM)
        result_card.pack(fill=tk.BOTH, expand=True)

        cols = ("a", "b", "size")
        self.tree = ttk.Treeview(result_card.body, columns=cols, show="headings",
                                 style="WC.Treeview", selectmode="extended")
        self.tree.heading("a", text="文件夹 A 中的文件")
        self.tree.heading("b", text="文件夹 B 中的文件")
        self.tree.heading("size", text="大小")
        self.tree.column("a", width=320, minwidth=140, anchor=tk.W)
        self.tree.column("b", width=320, minwidth=140, anchor=tk.W)
        self.tree.column("size", width=90, minwidth=70, anchor=tk.E)
        self.tree.tag_configure("odd", background=WC.CARD)
        self.tree.tag_configure("even", background=WC.CARD_ALT)

        scroll = ttk.Scrollbar(result_card.body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self._context_iid = None
        self.tree.bind("<Button-3>", self._show_context_menu)
        self.context_menu = tk.Menu(self.tree, tearoff=0)
        self.context_menu.add_command(label="打开 A 文件所在位置", command=lambda: self._open_side(0))
        self.context_menu.add_command(label="打开 B 文件所在位置", command=lambda: self._open_side(1))
        self.context_menu.add_separator()
        self.context_menu.add_command(label="删除 A 文件", command=lambda: self._delete_side(0))
        self.context_menu.add_command(label="删除 B 文件", command=lambda: self._delete_side(1))
        self.context_menu.add_command(label="删除该行两侧文件", command=self._delete_context_pair)

    def _path_row(self, parent, label, var, browse_cmd):
        WC = self.core.WC
        row = tk.Frame(parent, bg=WC.CARD)
        row.pack(fill=tk.X, pady=(0, tokens.SM))
        tk.Label(row, text=label, font=tokens.FONT_BODY,
                 bg=WC.CARD, fg=WC.TEXT, width=12, anchor="w").pack(side=tk.LEFT)
        make_entry(row, self.core, var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, tokens.SM), ipady=5)
        make_button(row, self.core, "浏览...", browse_cmd,
                    kind="secondary", padx=tokens.MD, pady=5).pack(side=tk.RIGHT)

    # ---------- 交互 ----------

    def _browse_a(self):
        self._browse(self.dir_a_var, "选择文件夹 A")

    def _browse_b(self):
        self._browse(self.dir_b_var, "选择文件夹 B")

    def _browse(self, var, title):
        initial = var.get().strip() or str(Path.home())
        path = filedialog.askdirectory(parent=self, title=title, initialdir=initial)
        if path:
            var.set(path)

    def _on_start(self):
        if self.busy:
            return
        dir_a = self.dir_a_var.get().strip()
        dir_b = self.dir_b_var.get().strip()
        if not dir_a or not os.path.isdir(dir_a):
            self.log_fn("[比对] 文件夹 A 不存在或未选择", "warn")
            return
        if not dir_b or not os.path.isdir(dir_b):
            self.log_fn("[比对] 文件夹 B 不存在或未选择", "warn")
            return
        if os.path.normcase(os.path.abspath(dir_a)) == os.path.normcase(os.path.abspath(dir_b)):
            self.log_fn("[比对] 请选择两个不同的文件夹", "warn")
            return

        self.busy = True
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.count_lbl.config(text="比对中...")
        self.status_fn("正在比对相同文件...", 0.0)

        self.engine = SyncEngine()
        self.engine.set_progress_callback(self._on_progress)
        self.engine.set_log_callback(self._on_engine_log)

        ignore = self.ignore_var.get().strip() or None
        self.log_fn(f"[比对] 开始: {dir_a} ↔ {dir_b}", "info")
        threading.Thread(
            target=self._worker, args=(dir_a, dir_b, ignore), daemon=True,
        ).start()

    def _worker(self, dir_a, dir_b, ignore):
        result = []
        try:
            result = self.engine.find_same_files(
                dir_a, dir_b, ignore_patterns=ignore, show_duplicates=False,
            )
        except Exception as exc:
            self._log_queue.put(f"[比对] 出错: {exc}")
        finally:
            self.after(0, self._on_done, result)

    def _on_progress(self, progress, current_file):
        try:
            self.after(0, self._apply_progress, progress, current_file)
        except Exception:
            pass

    def _apply_progress(self, progress, current_file):
        if not self.winfo_exists():
            return
        pct = max(0, min(100, int(progress or 0)))
        self.status_fn(f"比对中... {pct}%", pct / 100.0)

    def _on_engine_log(self, entry):
        self._log_queue.put(str(entry))

    def _drain_logs(self):
        try:
            while True:
                entry = self._log_queue.get_nowait()
                level = "err" if ("错误" in entry or "失败" in entry) else (
                    "warn" if "警告" in entry else "info"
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

    def _on_stop(self):
        if self.engine is not None:
            try:
                self.engine.stop()
            except Exception:
                pass
            self.log_fn("[比对] 已请求停止", "warn")

    def _on_done(self, result):
        stopped = bool(self.engine and self.engine.is_stopped())
        self.busy = False
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        self.results = list(result or [])
        self._render_results()
        if stopped:
            self.count_lbl.config(text="比对已停止")
            self.status_fn("比对已停止")
            self.log_fn("[比对] 已停止", "warn")
            return
        self.count_lbl.config(text=f"共 {len(self.results)} 对相同文件")
        self.status_fn("比对完成", 1.0)
        self.log_fn(f"[比对] 完成，共 {len(self.results)} 对相同文件", "ok")

    def _render_results(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        for index, pair in enumerate(self.results):
            path_a, path_b = pair[0], pair[1]
            try:
                size = os.path.getsize(path_a)
            except OSError:
                size = 0
            tag = "even" if index % 2 else "odd"
            self.tree.insert(
                "", "end",
                values=(path_a, path_b, self.core.human_size(size)),
                tags=(tag,),
            )

    def _on_clear(self):
        self.results = []
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.count_lbl.config(text="尚未比对")

    def _show_context_menu(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self._context_iid = iid
        if iid not in self.tree.selection():
            self.tree.selection_set(iid)
        self.context_menu.tk_popup(event.x_root, event.y_root)

    def _context_path(self, index):
        iid = self._context_iid
        if not iid or not self.tree.exists(iid):
            selection = self.tree.selection()
            iid = selection[0] if selection else None
        if not iid:
            return None
        values = self.tree.item(iid).get("values") or []
        return str(values[index]) if index < len(values) else None

    def _open_side(self, index):
        path = self._context_path(index)
        if path and os.path.isfile(path):
            try:
                os.startfile(os.path.dirname(path))
            except OSError as exc:
                self.log_fn(f"[比对] 打开所在位置失败: {exc}", "err")

    def _delete_side(self, index):
        path = self._context_path(index)
        if path:
            self._delete_paths([path])

    def _delete_context_pair(self):
        paths = [self._context_path(index) for index in (0, 1)]
        self._delete_paths([path for path in paths if path])

    def _on_delete(self):
        if self.busy:
            return
        paths = []
        for iid in self.tree.selection():
            values = self.tree.item(iid).get("values") or []
            paths.extend(str(values[index]) for index in (0, 1) if index < len(values))
        self._delete_paths(paths)

    def _delete_paths(self, paths):
        unique_paths = list(dict.fromkeys(path for path in paths if path))
        if not unique_paths:
            self.log_fn("[比对] 请先选择要删除的文件", "warn")
            return
        action = self.core.delete_action_text()
        preview = "\n".join(unique_paths[:10])
        more = f"\n... 以及另外 {len(unique_paths) - 10} 个文件" if len(unique_paths) > 10 else ""
        if not messagebox.askyesno(
            "确认删除",
            f"将以下 {len(unique_paths)} 个文件{action}？\n\n{preview}{more}",
            parent=self,
        ):
            return

        # 统一删除入口：策略(回收站/永久)与保护名单都由引擎决定
        stats = self.core.delete_paths(unique_paths)
        if stats["errors"]:
            self.log_fn(f"[比对] {stats['errors']} 个文件删除失败", "warn")
        if stats["skipped"]:
            self.log_fn(f"[比对] {stats['skipped']} 个文件命中保护名单，已跳过", "warn")
        removed = {path for path in unique_paths if not os.path.exists(path)}
        if removed:
            self.log_fn(f"[比对] 已{action} {len(removed)} 个文件", "ok")
            self.results = [
                pair for pair in self.results
                if pair[0] not in removed and pair[1] not in removed
            ]
            self._render_results()
        self.count_lbl.config(text=f"共 {len(self.results)} 对相同文件")
