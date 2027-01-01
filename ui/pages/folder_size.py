"""ui/pages/folder_size.py —— 文件夹大小页实装(FolderSizeTab)

从 cleaner.py 搬迁,扫描经 engine.analyzer.Analyzer,删除经统一删除入口。
无 tkinter 环境时 tk 等名字来自 ui.components.legacy 的垫片。
"""

import os
import shutil
import subprocess
import threading
from pathlib import Path

from engine.analyzer import Analyzer
from engine.fs_ops import delete_paths, human_size
from engine.targets import delete_action_text
from ui.components.legacy import (
    Card, TK_AVAILABLE, filedialog, flat_entry, messagebox, tk, ttk,
    wechat_button, wechat_optionmenu,
)
from ui.theme import palette


class FolderSizeTab:
    """Tab 3: 文件夹大小排序"""
    def __init__(self, parent, log_fn, status_fn):
        self.parent = tk.Frame(parent, bg=palette.WC.BG)
        self.log = log_fn
        self.set_status = status_fn
        self.busy = False
        self.analyzer = None
        self._build()

    def _build(self):
        bar = Card(self.parent, padding=12)
        bar.pack(fill=tk.X, padx=0, pady=(0, 8))

        top = tk.Frame(bar.pad_frame, bg=palette.WC.CARD)
        top.pack(fill=tk.X)
        top.columnconfigure(1, weight=1)

        tk.Label(top, text="扫描目录", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.path_var = tk.StringVar(value=str(Path.home()))
        path_entry = flat_entry(top, self.path_var)
        path_entry.grid(row=0, column=1, sticky="ew", padx=(0, 8), ipady=5)

        browse_btn = wechat_button(top, "浏览", self._browse, kind="default")
        browse_btn.grid(row=0, column=2, padx=(0, 8))

        self.scan_btn = wechat_button(top, "开始扫描", self._on_scan, kind="primary")
        self.scan_btn.grid(row=0, column=3, padx=(0, 8))
        self.cancel_btn = wechat_button(top, "取消", self._on_cancel, kind="default")
        self.cancel_btn.config(state=tk.DISABLED)
        self.cancel_btn.grid(row=0, column=4)

        filt = tk.Frame(bar.pad_frame, bg=palette.WC.CARD)
        filt.pack(fill=tk.X, pady=(10, 0))
        tk.Label(filt, text="递归深度", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.depth_var = tk.StringVar(value="3")
        depth_combo = wechat_optionmenu(filt, self.depth_var, ["1", "2", "3", "4", "5"], width=4)
        depth_combo.pack(side=tk.LEFT, padx=(0, 4))
        tk.Label(filt, text="层", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 16))

        tk.Label(filt, text="显示数量", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.top_n_var = tk.StringVar(value="50")
        n_combo = wechat_optionmenu(filt, self.top_n_var, ["20", "50", "100", "200"], width=5)
        n_combo.pack(side=tk.LEFT)

        # 结果区
        result_card = Card(self.parent, padding=8)
        result_card.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)

        cols = ("size", "files", "path")
        self.tree = ttk.Treeview(result_card.pad_frame, columns=cols, show="headings",
                                 style="palette.WC.Treeview", selectmode="extended")
        self.tree.heading("size", text="大小")
        self.tree.heading("files", text="文件数")
        self.tree.heading("path", text="路径")
        self.tree.column("size", width=120, anchor=tk.E)
        self.tree.column("files", width=100, anchor=tk.E)
        self.tree.column("path", width=700, anchor=tk.W)
        self.tree.tag_configure("odd", background=palette.WC.CARD)
        self.tree.tag_configure("even", background=palette.WC.CARD_ALT)
        scroll = ttk.Scrollbar(result_card.pad_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # 右键菜单
        self.tree.bind("<Button-3>", self._show_context_menu)
        self.context_menu = tk.Menu(self.tree, tearoff=0)
        self.context_menu.add_command(label="在资源管理器中打开", command=self._open_in_explorer)
        self.context_menu.add_command(label="复制路径", command=self._copy_path)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="复制所选到...", command=self._copy_selected)
        self.context_menu.add_command(label="移动所选到...", command=self._move_selected)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="删除所选", command=self._delete_selected)

    def _browse(self):
        d = filedialog.askdirectory(title="选择扫描目录", initialdir=self.path_var.get())
        if d:
            self.path_var.set(d)

    def _show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            if item not in self.tree.selection():
                self.tree.selection_set(item)
            self.context_menu.tk_popup(event.x_root, event.y_root)

    def _get_selected_path(self):
        sel = self.tree.selection()
        if not sel:
            return None
        return self.tree.item(sel[0])["values"][2]

    def _open_in_explorer(self):
        p = self._get_selected_path()
        if p and os.path.exists(p):
            subprocess.run(["explorer", p])

    def _copy_path(self):
        p = self._get_selected_path()
        if p:
            self.parent.clipboard_clear()
            self.parent.clipboard_append(p)
            self.log(f"[文件夹] 已复制路径: {p}", "ok")

    def _get_selected_paths(self):
        paths = []
        for iid in self.tree.selection():
            vals = self.tree.item(iid).get("values") or []
            if len(vals) > 2:
                paths.append(str(vals[2]))
        return paths

    def _copy_selected(self):
        self._transfer_selected(move=False)

    def _move_selected(self):
        self._transfer_selected(move=True)

    def _transfer_selected(self, move):
        if self.busy:
            return
        paths = [p for p in self._get_selected_paths() if os.path.isdir(p)]
        if not paths:
            return
        dest = filedialog.askdirectory(title="选择目标文件夹")
        if not dest:
            return
        dest_abs = os.path.abspath(dest)
        for src in paths:
            src_abs = os.path.abspath(src)
            try:
                if os.path.commonpath([src_abs, dest_abs]) == src_abs:
                    messagebox.showerror("无法操作", f"目标不能是源文件夹自身或其子目录:\n{src}")
                    return
            except ValueError:
                pass
            if move and os.path.normcase(os.path.dirname(src_abs)) == os.path.normcase(dest_abs):
                messagebox.showerror("无法移动", f"目标位置与源文件夹当前位置相同:\n{src}")
                return
        if move and not messagebox.askyesno(
            "确认移动", f"将 {len(paths)} 个文件夹移动到:\n{dest}\n\n是否继续?"
        ):
            return
        op = "移动" if move else "复制"
        self.busy = True
        self.scan_btn.config(state=tk.DISABLED)
        self.log(f"[文件夹] 开始{op} {len(paths)} 个文件夹到 {dest}", "info")
        threading.Thread(
            target=self._transfer_worker, args=(paths, dest, move), daemon=True
        ).start()

    def _transfer_worker(self, paths, dest, move):
        ok = fail = 0
        op = "移动" if move else "复制"
        for src in paths:
            try:
                name = os.path.basename(os.path.normpath(src))
                target = os.path.join(dest, name)
                if os.path.exists(target):
                    i = 1
                    while os.path.exists(target):
                        target = os.path.join(dest, f"{name} ({i})")
                        i += 1
                if move:
                    shutil.move(src, target)
                else:
                    shutil.copytree(src, target)
                ok += 1
            except Exception as e:
                fail += 1
                self.log(f"[文件夹] {op}失败: {src}: {e}", "err")
        self.parent.after(0, self._transfer_done, ok, fail, move)

    def _transfer_done(self, ok, fail, move):
        op = "移动" if move else "复制"
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.log(
            f"[文件夹] {op}完成: 成功 {ok} 个" + (f", 失败 {fail} 个" if fail else ""),
            "ok" if fail == 0 else "warn",
        )
        if move:
            for iid in list(self.tree.get_children()):
                vals = self.tree.item(iid).get("values") or []
                if len(vals) > 2 and not os.path.exists(str(vals[2])):
                    self.tree.delete(iid)

    def _delete_selected(self):
        paths = [p for p in self._get_selected_paths() if os.path.isdir(p)]
        if not paths:
            return
        action = delete_action_text()
        preview = "\n".join(paths[:10])
        if len(paths) > 10:
            preview += f"\n... 以及另外 {len(paths) - 10} 个文件夹"
        if not messagebox.askyesno(
            "确认删除", f"将以下 {len(paths)} 个文件夹{action}?\n\n{preview}"
        ):
            return
        stats = delete_paths(paths)
        msg = f"[文件夹] 已{action} {stats['ok']} 个"
        if stats["errors"]:
            msg += f", 失败 {stats['errors']} 个"
        if stats["skipped"]:
            msg += f", 跳过(受保护) {stats['skipped']} 个"
        self.log(msg, "ok" if not stats["errors"] else "warn")
        for iid in list(self.tree.get_children()):
            vals = self.tree.item(iid).get("values") or []
            if len(vals) > 2 and str(vals[2]) in set(paths) \
                    and not os.path.exists(str(vals[2])):
                self.tree.delete(iid)

    def _on_scan(self):
        if self.busy:
            return
        try:
            depth = int(self.depth_var.get())
            top_n = int(self.top_n_var.get())
            path = self.path_var.get().strip()
        except ValueError:
            messagebox.showerror("错误", "深度和数量必须是数字")
            return
        if not path or not Path(path).exists():
            messagebox.showerror("错误", f"目录不存在: {path}")
            return

        for item in self.tree.get_children():
            self.tree.delete(item)

        self.busy = True
        self.scan_btn.config(state=tk.DISABLED)
        self.cancel_btn.config(state=tk.NORMAL)
        self.set_status(f"扫描 {path} ...", 0)
        self.log(f"[文件夹] 开始扫描: {path} (深度 {depth}, Top {top_n})", "info")
        self.analyzer = Analyzer(
            log_callback=lambda *a, **kw: self.log(a[0] if a else ""),
            progress_callback=lambda *a, **kw: self.set_status(
                a[1] if len(a) > 1 else "", a[0] if a else 0
            ),
        )
        threading.Thread(
            target=self._scan_worker, args=(path, depth, top_n),
            daemon=True
        ).start()

    def _scan_worker(self, path, depth, top_n):
        try:
            results = self.analyzer.find_large_dirs(path, top_n=top_n, max_depth=depth)
            for i, r in enumerate(results):
                tag = "even" if i % 2 else "odd"
                self.parent.after(0, lambda r=r, tag=tag: self.tree.insert(
                    "", "end",
                    values=(human_size(r["size"]), f"{r['files']:,}", r["path"]),
                    tags=(tag,)
                ))
            self.log(f"[文件夹] 完成,显示 {len(results)} 个", "ok")
        except Exception as e:
            self.log(f"[文件夹] 扫描出错: {e}", "err")
        finally:
            self.parent.after(0, self._scan_done)

    def _scan_done(self):
        self.busy = False
        self.scan_btn.config(state=tk.NORMAL)
        self.cancel_btn.config(state=tk.DISABLED)
        self.set_status("扫描完成", 1.0)

    def _on_cancel(self):
        if self.analyzer:
            self.analyzer.cancel()
        self.log("已请求取消,请稍候...", "warn")



if TK_AVAILABLE:
    class FolderSizePage(tk.Frame):
        """页面栈入口:包装 FolderSizeTab,构造签名与旧 ui/pages 版本一致。"""

        def __init__(self, parent, core, log_fn, status_fn):
            super().__init__(parent, bg=palette.WC.BG)
            self.core = core
            self.tab = FolderSizeTab(self, log_fn, status_fn)
            self.tab.parent.pack(fill=tk.BOTH, expand=True)
else:  # pragma: no cover - 无 tkinter 环境
    class FolderSizePage:
        """无 tkinter 时的占位:导入不炸,构造即报错。"""

        def __init__(self, *_args, **_kwargs):
            raise RuntimeError("当前环境没有 tkinter,GUI 页面不可用")
