"""相同文件比对页：比较两个文件夹中内容相同的文件（大小预筛 + MD5）。

后端复用 file_sync.SyncEngine.find_same_files（移植自 MyFileManager）。

P2-10（删除语义）：结果表的每一行是「A 的一份 + B 的一份」，
所以删除入口按**单侧**拆开：
  - 主入口「删除 A 侧选中」/「删除 B 侧选中」：只动一侧，另一侧的同一份内容保留；
  - 次要入口「删除此组两侧」：先弹提示，再要用户敲 DELETE 强确认，
    语义是「把这份内容彻底删掉」，默认不给，避免一次点错毁掉两份。

P2-6（线程）：worker 线程只碰引擎与队列，界面更新一律经 self.after 回主线程。
"""

import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from file_sync import SyncEngine
from ui.components import policy_text
from ui.components.buttons import make_button
from ui.components.cards import Card, HintLabel, SectionTitle
from ui.components.inputs import make_entry
from ui.pages._common import (
    DESTRUCTIVE_KEYWORD,
    confirm_title,
    deleted_phrase,
    delete_paths,
    describe_delete_policy,
    open_parent_folder,
    resolve_delete_policy,
    typed_confirm,
    validate_dir_pair,
)
from ui.theme import tokens

# 结果表列序：A 侧 / B 侧 / 大小。两侧删除都按这个下标取路径。
SIDE_A = 0
SIDE_B = 1
SIDE_LABELS = {SIDE_A: "A", SIDE_B: "B"}

# 本页删除动作的真实策略（policy_text.PAGE_POLICY["same"] = 回收站）。
# 「删除此组两侧」是内容彻底删除，永远走永久删除，不受这里影响。
PAGE_KEY = "same"

# 单侧删除走永久删除时才附加的提醒（可恢复时不会出现）
_PERMANENT_HINT = "提示：此操作不可撤销，请确认后再继续。"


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

        # 第一行：查找 / 停止 / 清空
        actions = tk.Frame(self, bg=WC.BG)
        actions.pack(fill=tk.X, pady=(0, tokens.SM))

        self.start_btn = make_button(actions, self.core, "查找相同文件", self._on_start,
                                     kind="primary", padx=tokens.LG, pady=6)
        self.start_btn.pack(side=tk.LEFT)

        self.stop_btn = make_button(actions, self.core, "停止", self._on_stop,
                                    kind="secondary", padx=tokens.LG, pady=6)
        self.stop_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))
        self.stop_btn.config(state=tk.DISABLED)

        self.clear_btn = make_button(actions, self.core, "清空结果", self._on_clear,
                                     kind="ghost", padx=tokens.MD, pady=6)
        self.clear_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))

        self.count_lbl = tk.Label(actions, text="尚未比对", font=tokens.FONT_SMALL,
                                  bg=WC.BG, fg=WC.TEXT2)
        self.count_lbl.pack(side=tk.RIGHT)

        # 第二行：删除入口。单侧两个主入口 + 次要位置的「两侧」强确认入口。
        delete_bar = tk.Frame(self, bg=WC.BG)
        delete_bar.pack(fill=tk.X, pady=(0, tokens.MD))

        tk.Label(delete_bar, text="删除选中行：", font=tokens.FONT_SMALL,
                 bg=WC.BG, fg=WC.TEXT2).pack(side=tk.LEFT)

        self.delete_a_btn = make_button(
            delete_bar, self.core, "删除 A 侧选中", lambda: self._on_delete_side(SIDE_A),
            kind="secondary", padx=tokens.MD, pady=5)
        self.delete_a_btn.pack(side=tk.LEFT, padx=(tokens.XS, 0))

        self.delete_b_btn = make_button(
            delete_bar, self.core, "删除 B 侧选中", lambda: self._on_delete_side(SIDE_B),
            kind="secondary", padx=tokens.MD, pady=5)
        self.delete_b_btn.pack(side=tk.LEFT, padx=(tokens.SM, 0))

        self.pair_hint_lbl = tk.Label(
            delete_bar, text="（只删一侧，另一侧内容保留）", font=tokens.FONT_SMALL,
            bg=WC.BG, fg=WC.TEXT3)
        self.pair_hint_lbl.pack(side=tk.LEFT, padx=(tokens.SM, 0))

        # 次要位置：靠右、低强调的「删除此组两侧」，需要强确认
        self.delete_pair_btn = make_button(
            delete_bar, self.core, "删除此组两侧…", self._on_delete_both,
            kind="ghost", padx=tokens.SM, pady=5)
        self.delete_pair_btn.pack(side=tk.RIGHT)

        # 说明句从真实策略派生（policy_text 单一出处）：
        # 单侧删除走回收站，两侧删除是内容彻底删除，两者要分别说清。
        self.hint = HintLabel(
            self, self.core,
            "说明：基于文件内容（大小 + MD5）比对，与文件名无关。"
            "删除按单侧执行：请分别选「A 侧」或「B 侧」，"
            f"单侧删除的后果是「{describe_delete_policy(self.core, page=PAGE_KEY, short=True)}」；"
            "「删除此组两侧」会把这份内容在两边的副本一起删掉"
            f"（{describe_delete_policy(self.core, explicit='permanent', short=True)}），"
            f"需输入 {DESTRUCTIVE_KEYWORD} 确认。",
        )
        self.hint.pack(side=tk.BOTTOM, fill=tk.X, pady=(tokens.SM, 0))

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
        self.context_menu.add_command(label="打开 A 文件所在位置",
                                      command=lambda: self._open_side(SIDE_A))
        self.context_menu.add_command(label="打开 B 文件所在位置",
                                      command=lambda: self._open_side(SIDE_B))
        self.context_menu.add_separator()
        self.context_menu.add_command(label="删除 A 侧选中",
                                      command=lambda: self._on_delete_side(SIDE_A))
        self.context_menu.add_command(label="删除 B 侧选中",
                                      command=lambda: self._on_delete_side(SIDE_B))
        self.context_menu.add_separator()
        self.context_menu.add_command(
            label=f"删除该行两侧（需输入 {DESTRUCTIVE_KEYWORD}）", command=self._on_delete_both)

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
        initial = var.get().strip()
        if not initial or not os.path.isdir(initial):
            initial = os.path.expanduser("~")
        path = filedialog.askdirectory(parent=self, title=title, initialdir=initial)
        if path:
            var.set(path)

    def _on_start(self):
        if self.busy:
            return
        dir_a, dir_b, error = validate_dir_pair(
            self.dir_a_var.get().strip(), self.dir_b_var.get().strip())
        if error:
            # 同一个目录 / 互相包含 在这里就被挡下：否则「删除一侧」会
            # 连带把对面的比对基准也删掉，结果表会整体失真。
            self.log_fn(f"[比对] {error}", "warn")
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
        # 线程里只碰引擎与队列，不碰任何 Tk 控件（P2-6 线程范式）：
        # 完成/进度/日志一律经 _log_queue 与 self.after 回到主线程。
        result = []
        try:
            result = self.engine.find_same_files(
                dir_a, dir_b, ignore_patterns=ignore, show_duplicates=False,
            )
        except Exception as exc:
            self._log_queue.put(f"[比对] 出错: {exc}")
        finally:
            self._post(self._on_done, result)

    def _post(self, callback, *args):
        """把回调投递回 Tk 主线程（self.after 在 Tk 里是线程安全的）。"""
        try:
            self.after(0, callback, *args)
        except (RuntimeError, tk.TclError):
            pass

    def _on_progress(self, progress, current_file):
        self._post(self._apply_progress, progress, current_file)

    def _apply_progress(self, progress, current_file):
        if not self.winfo_exists():
            return
        pct = max(0, min(100, int(progress or 0)))
        self.status_fn(f"比对中... {pct}%", pct / 100.0)

    def _on_engine_log(self, entry):
        # 引擎日志可能来自任意线程，只入队，由主线程定时取走。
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
            if self.winfo_exists():
                self.after(200, self._drain_logs)
        except tk.TclError:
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
            if not open_parent_folder(self.core, path):
                self.log_fn(f"[比对] 打开所在位置失败: {path}", "err")

    # ---------- 删除：单侧 / 两侧 ----------

    def _selected_side_paths(self, index):
        """当前选中行里某一侧的路径（去重保序）。"""
        paths = []
        for iid in self.tree.selection():
            values = self.tree.item(iid).get("values") or []
            if index < len(values):
                paths.append(str(values[index]))
        return list(dict.fromkeys(path for path in paths if path))

    def _on_delete_side(self, index):
        """单侧删除：主入口。只删 A 侧或只删 B 侧，另一侧的同一份内容保留。"""
        if self.busy:
            return
        label = SIDE_LABELS.get(index, "?")
        paths = self._selected_side_paths(index)
        if not paths:
            self.log_fn(f"[比对] 请先勾选要删除的「{label} 侧」行", "warn")
            return
        policy = resolve_delete_policy(self.core, page=PAGE_KEY)
        preview = "\n".join(paths[:10])
        more = f"\n... 以及另外 {len(paths) - 10} 个文件" if len(paths) > 10 else ""
        body = (f"{describe_delete_policy(self.core, explicit=policy)}\n\n"
                f"仅删除 {label} 侧这 {len(paths)} 个文件，另一侧的内容保留：\n\n"
                f"{preview}{more}")
        hint = self._side_confirm_hint(policy)
        if hint:
            body = f"{hint}\n\n{body}"
        if not messagebox.askyesno(
            f"{confirm_title(self.core, explicit=policy, page=PAGE_KEY)}（{label} 侧）",
            body,
            parent=self,
        ):
            return
        self._apply_delete(paths, policy=policy, permanent=False)

    def _side_confirm_hint(self, policy):
        """单侧删除的额外提醒：只有不可恢复时才补一句（可恢复留空）。"""
        if policy_text.is_recoverable(policy):
            return ""
        return policy_text.confirm_hint(policy) or _PERMANENT_HINT

    def _on_delete_both(self):
        """次要入口「删除此组两侧」：语义是彻底删掉这份内容，需强确认。"""
        if self.busy:
            return
        selection = list(self.tree.selection())
        if not selection:
            self.log_fn("[比对] 请先勾选要删除的行", "warn")
            return
        paths = []
        for iid in selection:
            values = self.tree.item(iid).get("values") or []
            paths.extend(str(values[index]) for index in (SIDE_A, SIDE_B)
                         if index < len(values))
        paths = list(dict.fromkeys(path for path in paths if path))
        if not paths:
            self.log_fn("[比对] 选中行没有可删除的路径", "warn")
            return

        preview = "\n".join(paths[:6])
        more = f"\n... 以及另外 {len(paths) - 6} 个文件" if len(paths) > 6 else ""
        # 第一道：普通确认，把「两份一起没了」说在前面
        if not messagebox.askyesno(
            "删除此组两侧（内容彻底删除）",
            f"这一操作会把选中的 {len(selection)} 组相同文件的**两侧**副本一起删掉，"
            f"共 {len(paths)} 个文件。\n"
            "两侧都删掉后这份内容就没有了，任何一侧都找不回来。\n"
            "只想清掉多余副本时，请改用「删除 A 侧选中」或「删除 B 侧选中」。\n\n"
            f"{describe_delete_policy(self.core, explicit='permanent')}\n\n"
            f"{preview}{more}\n\n继续？",
            parent=self,
        ):
            return
        # 第二道：强确认，输入 DELETE（引擎既有 ask_typed_confirmation）
        if not typed_confirm(
            self.core, self,
            "强确认：删除两侧",
            f"请确认你明白「两侧文件都会被彻底删除」：\n{preview}{more}\n\n"
            f"输入 {DESTRUCTIVE_KEYWORD} 以继续（大小写敏感）：",
            DESTRUCTIVE_KEYWORD,
        ):
            self.log_fn("[比对] 已取消「删除此组两侧」", "info")
            return
        self._apply_delete(paths, policy="permanent", permanent=True)

    def _apply_delete(self, paths, policy=None, permanent=False):
        """真正执行删除，并同步清理结果表与计数。"""
        done, failed = delete_paths(self.core, paths, policy=policy, permanent=permanent)
        phrase = deleted_phrase(self.core, policy=policy, permanent=permanent)
        if failed:
            self.log_fn(f"[比对] {len(failed)} 个文件{phrase}失败", "warn")
        if done:
            self.log_fn(f"[比对] 已{phrase} {len(done)} 个文件", "ok")
            self._drop_results(set(done))
        self.count_lbl.config(text=f"共 {len(self.results)} 对相同文件")

    def _drop_results(self, removed):
        """成功删除后把相关行从结果表里去掉（两侧都还有效的配对才保留）。"""
        if not removed:
            return
        kept = []
        for pair in self.results:
            path_a, path_b = pair[0], pair[1]
            if path_a in removed or path_b in removed:
                continue
            # 一侧已被删掉时该配对其实也失效了
            if not os.path.exists(path_a) or not os.path.exists(path_b):
                continue
            kept.append(pair)
        self.results = kept
        self._render_results()