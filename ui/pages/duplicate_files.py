"""ui/pages/duplicate_files.py —— 重复文件页实装(DuplicateTab)

从 cleaner.py 搬迁,查重经 engine.analyzer.Analyzer,删除经统一删除入口。
无 tkinter 环境时 tk 等名字来自 ui.components.legacy 的垫片。
"""

import os
import subprocess
import threading
import traceback
from pathlib import Path

from engine.analyzer import Analyzer
from engine.fs_ops import delete_paths, human_size
from engine.targets import delete_action_text
from ui.components.legacy import (
    Card, TK_AVAILABLE, filedialog, flat_entry, messagebox, tk, ttk,
    wechat_button, wechat_optionmenu,
)
from ui.theme import palette


class DuplicateTab:
    """Tab 4: 重复文件查找"""
    def __init__(self, parent, log_fn, status_fn):
        self.parent = tk.Frame(parent, bg=palette.WC.BG)
        self.log = log_fn
        self.set_status = status_fn
        self.busy = False
        self.analyzer = None
        self.duplicates = []  # 全部组
        self.check_vars = {}  # path -> IntVar
        self._build()

    def _build(self):
        # 工具栏
        bar = Card(self.parent, padding=12)
        bar.pack(fill=tk.X, padx=0, pady=(0, 8))

        top = tk.Frame(bar.pad_frame, bg=palette.WC.CARD)
        top.pack(fill=tk.X)
        top.columnconfigure(1, weight=1)

        tk.Label(top, text="扫描目录", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.path_var = tk.StringVar(value=str(Path.home() / "Documents"))
        path_entry = flat_entry(top, self.path_var)
        path_entry.grid(row=0, column=1, sticky="ew", padx=(0, 8), ipady=5)

        browse_btn = wechat_button(top, "浏览", self._browse, kind="default")
        browse_btn.grid(row=0, column=2, padx=(0, 8))

        self.scan_btn = wechat_button(top, "查找重复", self._on_scan, kind="primary")
        self.scan_btn.grid(row=0, column=3, padx=(0, 8))
        self.cancel_btn = wechat_button(top, "取消", self._on_cancel, kind="default")
        self.cancel_btn.config(state=tk.DISABLED)
        self.cancel_btn.grid(row=0, column=4)

        actions = tk.Frame(bar.pad_frame, bg=palette.WC.CARD)
        actions.pack(fill=tk.X, pady=(10, 0))
        tk.Label(actions, text="最小文件", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.min_size_var = tk.StringVar(value="1")
        size_combo = wechat_optionmenu(actions, self.min_size_var, ["1", "10", "50", "100", "500"], width=5)
        size_combo.pack(side=tk.LEFT, padx=(0, 4))
        tk.Label(actions, text="MB", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT)

        self.summary_lbl = tk.Label(actions, text="", font=("Microsoft YaHei UI", 10),
                                    bg=palette.WC.CARD, fg=palette.WC.GREEN)
        self.summary_lbl.pack(side=tk.LEFT, padx=(20, 6))
        expand_btn = wechat_button(actions, "▼ 全部展开", self._expand_all, kind="ghost",
                                    font=("Microsoft YaHei UI", 9), padx=10, pady=3)
        expand_btn.pack(side=tk.RIGHT, padx=(8, 0))
        self.delete_btn = wechat_button(actions, "删除选中", self._on_delete, kind="danger")
        self.delete_btn.config(state=tk.DISABLED)
        self.delete_btn.pack(side=tk.RIGHT)

        # 结果区(分组展示)
        result_card = Card(self.parent, padding=8)
        result_card.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)

        # 用 Treeview,带组头(用 ¶ 标识)
        cols = ("select", "path", "size")
        self.tree = ttk.Treeview(result_card.pad_frame, columns=cols, show="headings",
                                 style="palette.WC.Treeview")
        self.tree.heading("select", text="选择")
        self.tree.heading("path", text="路径")
        self.tree.heading("size", text="大小")
        self.tree.column("select", width=60, anchor=tk.CENTER)
        self.tree.column("path", width=750, anchor=tk.W)
        self.tree.column("size", width=120, anchor=tk.E)
        self.tree.tag_configure("group", background=palette.WC.GREEN_LIGHT,
                                foreground=palette.WC.TEXT, font=("Microsoft YaHei UI", 10, "bold"))
        self.tree.tag_configure("file", background=palette.WC.CARD)
        scroll = ttk.Scrollbar(result_card.pad_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<Button-3>", self._show_context_menu)
        self.context_menu = tk.Menu(self.tree, tearoff=0)
        self.context_menu.add_command(label="在资源管理器中打开", command=self._open_in_explorer)
        self.context_menu.add_command(label="复制路径", command=self._copy_path)

    def _browse(self):
        d = filedialog.askdirectory(title="选择扫描目录", initialdir=self.path_var.get())
        if d:
            self.path_var.set(d)

    def _on_click(self, event):
        item = self.tree.identify_row(event.y)
        col = self.tree.identify_column(event.x)
        if not item or col != "#1":
            return
        vals = self.tree.item(item, "values")
        if not vals or vals[0] == "■":  # 组头
            return
        path = vals[1]
        var = self.check_vars.get(path)
        if var is None:
            return
        var.set(1 - var.get())
        new_mark = "☑" if var.get() else "☐"
        self.tree.item(item, values=(new_mark, path, vals[2]))

    def _show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.context_menu.tk_popup(event.x_root, event.y_root)

    def _get_selected_path(self):
        sel = self.tree.selection()
        if not sel:
            return None
        vals = self.tree.item(sel[0])["values"]
        return vals[1] if len(vals) > 1 else None

    def _open_in_explorer(self):
        p = self._get_selected_path()
        if p and os.path.exists(p):
            subprocess.run(["explorer", "/select,", p])

    def _copy_path(self):
        p = self._get_selected_path()
        if p:
            self.parent.clipboard_clear()
            self.parent.clipboard_append(p)
            self.log(f"已复制: {p}", "ok")

    def _on_scan(self):
        if self.busy:
            return
        try:
            min_size_mb = int(self.min_size_var.get())
            path = self.path_var.get().strip()
        except ValueError:
            messagebox.showerror("错误", "最小大小必须是数字")
            return
        if not path or not Path(path).exists():
            messagebox.showerror("错误", f"目录不存在: {path}")
            return

        for item in self.tree.get_children():
            self.tree.delete(item)
        self.check_vars.clear()
        self.duplicates = []

        self.busy = True
        self.scan_btn.config(state=tk.DISABLED)
        self.cancel_btn.config(state=tk.NORMAL)
        self.delete_btn.config(state=tk.DISABLED)
        self.set_status(f"查找重复 {path} ...", 0)
        self.log(f"[重复] 开始: {path} (≥ {min_size_mb} MB)", "info")
        self.analyzer = Analyzer(
            log_callback=lambda *a, **kw: self.log(a[0] if a else ""),
            progress_callback=lambda *a, **kw: self.set_status(
                a[1] if len(a) > 1 else "", a[0] if a else 0
            ),
        )
        threading.Thread(
            target=self._scan_worker, args=(path, min_size_mb * 1024 * 1024),
            daemon=True
        ).start()

    def _scan_worker(self, path, min_size):
        try:
            results = self.analyzer.find_duplicates(path, min_size=min_size)
            self.duplicates = results
            # 按扩展名分组(每组是一个类别,内含若干重复组)
            from collections import defaultdict
            ext_groups = defaultdict(list)  # ext -> [group]
            for group in results:
                if not group:
                    continue
                # 取该组所有文件的扩展名(应该都一致,取第一个)
                ext = os.path.splitext(group[0]["path"])[1].lower() or "(无扩展名)"
                ext_groups[ext].append(group)

            # 渲染:按扩展名分类,每类下面再列重复组
            for ext, groups in sorted(ext_groups.items(), key=lambda x: -sum(
                g[0]["size"] * (len(g) - 1) for g in x[1]
            )):
                ext_waste = sum(g[0]["size"] * (len(g) - 1) for g in groups)
                ext_files = sum(len(g) for g in groups)
                # 类别头
                self.parent.after(0, lambda ext=ext, w=ext_waste, n=ext_files: self.tree.insert(
                    "", "end",
                    values=("▼", f"▸ {ext}  ·  {len(groups)} 组  ·  {ext_files} 个文件  ·  浪费 {human_size(w)}", ""),
                    tags=("group",), open=True
                ))
                for i, group in enumerate(groups, 1):
                    wasted = group[0]["size"] * (len(group) - 1)
                    header = f"  · 第 {i} 组({len(group)} 个,浪费 {human_size(wasted)})"
                    self.parent.after(0, lambda h=header: self.tree.insert(
                        "", "end", values=("■", h, ""), tags=("group",), open=True
                    ))
                    for f in group:
                        p = f["path"]
                        var = tk.IntVar(value=0)  # 默认不勾,让用户自己挑保留哪个
                        self.check_vars[p] = var
                        self.parent.after(0, lambda p=p, s=human_size(f["size"]): self.tree.insert(
                            "", "end", values=("☐", p, s), tags=("file",)
                        ))
            total_waste = sum(
                group[0]["size"] * (len(group) - 1) for group in results if group
            )
            self.parent.after(0, lambda: self.summary_lbl.config(
                text=f"共 {len(ext_groups)} 个类别 / {len(results)} 组,可节省 {human_size(total_waste)}"
            ))
            self.parent.after(0, lambda: self.delete_btn.config(state=tk.NORMAL))
            self.log(f"[重复] 完成:共 {len(results)} 组,按 {len(ext_groups)} 个扩展名分类", "ok")
        except Exception as e:
            self.log(f"[重复] 出错: {e}", "err")
            import traceback
            self.log(traceback.format_exc(), "err")
        finally:
            self.parent.after(0, self._scan_done)

    def _scan_done(self):
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.cancel_btn.config(state=tk.DISABLED)
        self.set_status("查找完成", 1.0)

    def _expand_all(self):
        """展开所有节点。"""
        def _open_all(item=""):
            self.tree.item(item, open=True)
            for child in self.tree.get_children(item):
                _open_all(child)
        _open_all()
        self.log("[重复] 已展开所有节点", "info")

    def _on_delete(self):
        if not self.duplicates:
            return
        # 收集选中的
        to_delete = []
        for path, var in self.check_vars.items():
            if var.get():
                to_delete.append(path)
        if not to_delete:
            messagebox.showwarning("提示", "请先勾选要删除的文件")
            return
        action = delete_action_text()
        if not messagebox.askyesno(
            "确认删除",
            f"将{action} {len(to_delete)} 个文件。\n\n"
            f"建议:每组至少保留 1 个文件!\n\n是否继续?"
        ):
            return
        stats = delete_paths(to_delete)
        ok = stats["ok"]
        failed_paths = stats["failed"]
        self.log(
            f"[删除] 完成: {action} {ok} 个,失败 {len(failed_paths)} 个"
            + (f",跳过(受保护) {stats['skipped']} 个" if stats["skipped"] else ""),
            "ok" if not failed_paths else "warn",
        )
        if failed_paths:
            preview = "\n".join(failed_paths[:5])
            more = f"\n...等 {len(failed_paths)} 个" if len(failed_paths) > 5 else ""
            self.log(f"[删除] 失败文件:\n{preview}{more}", "warn")
            messagebox.showwarning(
                "部分失败",
                f"已{action} {ok} 个,{len(failed_paths)} 个失败。\n"
                f"前几个失败路径:\n{preview}{more}",
            )
        else:
            messagebox.showinfo("完成", f"已{action} {ok} 个文件")

    def _on_cancel(self):
        if self.analyzer:
            self.analyzer.cancel()
        self.log("已请求取消,请稍候...", "warn")



if TK_AVAILABLE:
    class DuplicateFilesPage(tk.Frame):
        """页面栈入口:包装 DuplicateTab,构造签名与旧 ui/pages 版本一致。"""

        def __init__(self, parent, core, log_fn, status_fn):
            super().__init__(parent, bg=palette.WC.BG)
            self.core = core
            self.tab = DuplicateTab(self, log_fn, status_fn)
            self.tab.parent.pack(fill=tk.BOTH, expand=True)
else:  # pragma: no cover - 无 tkinter 环境
    class DuplicateFilesPage:
        """无 tkinter 时的占位:导入不炸,构造即报错。"""

        def __init__(self, *_args, **_kwargs):
            raise RuntimeError("当前环境没有 tkinter,GUI 页面不可用")
