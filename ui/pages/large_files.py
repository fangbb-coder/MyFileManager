"""ui/pages/large_files.py —— 大文件页实装(BigFilesTab)

从 cleaner.py 搬迁,扫描经 engine.analyzer.Analyzer,删除经统一删除入口。
无 tkinter 环境时 tk 等名字来自 ui.components.legacy 的垫片。
"""

import os
import shutil
import subprocess
import threading
from datetime import datetime, timedelta
from pathlib import Path

from engine.analyzer import Analyzer
from engine.fs_ops import delete_paths, human_size
from engine.targets import delete_action_text
from ui.components.legacy import (
    Card, TK_AVAILABLE, filedialog, flat_entry, messagebox, tk, ttk,
    wechat_button, wechat_optionmenu,
)
from ui.theme import palette


class BigFilesTab:
    """Tab 2: 大文件扫描"""
    def __init__(self, parent, log_fn, status_fn):
        self.parent = tk.Frame(parent, bg=palette.WC.BG)
        self.log = log_fn
        self.set_status = status_fn
        self.busy = False
        self.analyzer = None
        self._build()

    def _build(self):
        # 工具栏
        bar = Card(self.parent, padding=12)
        bar.pack(fill=tk.X, padx=0, pady=(0, 8))
        bar_inner = bar.pad_frame

        # 工具栏分行：第一行目录与扫描操作，第二行筛选，第三行排除规则。
        # 用 grid 给路径列伸缩，避免右侧按钮在窄窗口或高 DPI 下被挤出。
        top = tk.Frame(bar_inner, bg=palette.WC.CARD)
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

        filt = tk.Frame(bar_inner, bg=palette.WC.CARD)
        filt.pack(fill=tk.X, pady=(10, 0))

        tk.Label(filt, text="最小文件", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.min_size_var = tk.StringVar(value="100")
        size_combo = wechat_optionmenu(filt, self.min_size_var, ["10", "50", "100", "500", "1024"], width=6)
        size_combo.pack(side=tk.LEFT, padx=(0, 4))
        tk.Label(filt, text="MB", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 16))

        tk.Label(filt, text="显示数量", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.top_n_var = tk.StringVar(value="100")
        n_combo = wechat_optionmenu(filt, self.top_n_var, ["50", "100", "200", "500"], width=5)
        n_combo.pack(side=tk.LEFT, padx=(0, 16))

        tk.Label(filt, text="修改时间", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.time_var = tk.StringVar(value="不限")
        time_combo = wechat_optionmenu(
            filt, self.time_var,
            ["不限", "近 1 年", "近 2 年", "近 5 年"], width=8
        )
        time_combo.pack(side=tk.LEFT)

        exclude = tk.Frame(bar_inner, bg=palette.WC.CARD)
        exclude.pack(fill=tk.X, pady=(10, 0))
        tk.Label(exclude, text="文件类型", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 6))
        self.ext_var = tk.StringVar(value="全部")
        ext_options = ["全部", "视频(.mp4,.mkv,.avi)", "图片(.jpg,.png,.psd)",
                       "压缩包(.zip,.rar,.7z)", "镜像(.iso)", "可执行(.exe,.msi)"]
        ext_combo = wechat_optionmenu(exclude, self.ext_var, ext_options, width=20)
        ext_combo.pack(side=tk.LEFT, padx=(0, 16))
        tk.Label(exclude, text="排除目录", font=("Microsoft YaHei UI", 10),
                 bg=palette.WC.CARD, fg=palette.WC.TEXT2).pack(side=tk.LEFT, padx=(0, 8))
        self.skip_var = tk.StringVar(value="node_modules,.git,.venv,__pycache__")
        skip_entry = flat_entry(exclude, self.skip_var)
        skip_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)

        # 结果区
        result_card = Card(self.parent, padding=8)
        result_card.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)

        cols = ("size", "path", "mtime")
        self.tree = ttk.Treeview(result_card.pad_frame, columns=cols, show="headings",
                                 style="palette.WC.Treeview", selectmode="extended")
        self.tree.heading("size", text="大小")
        self.tree.heading("path", text="路径")
        self.tree.heading("mtime", text="修改时间")
        self.tree.column("size", width=120, anchor=tk.E)
        self.tree.column("path", width=600, anchor=tk.W)
        self.tree.column("mtime", width=180, anchor=tk.W)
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
        return self.tree.item(sel[0])["values"][1]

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

    def _get_selected_paths(self):
        paths = []
        for iid in self.tree.selection():
            vals = self.tree.item(iid).get("values") or []
            if len(vals) > 1:
                paths.append(str(vals[1]))
        return paths

    def _copy_selected(self):
        self._transfer_selected(move=False)

    def _move_selected(self):
        self._transfer_selected(move=True)

    def _transfer_selected(self, move):
        paths = [p for p in self._get_selected_paths() if os.path.exists(p)]
        if not paths:
            return
        dest = filedialog.askdirectory(title="选择目标文件夹")
        if not dest:
            return
        if move and not messagebox.askyesno(
            "确认移动",
            f"将 {len(paths)} 个文件移动到:\n{dest}\n\n移动后源文件将被删除,是否继续?",
        ):
            return
        op = "移动" if move else "复制"
        self.log(f"[大文件] 开始{op} {len(paths)} 个文件到 {dest}", "info")
        threading.Thread(
            target=self._transfer_worker, args=(paths, dest, move), daemon=True
        ).start()

    def _transfer_worker(self, paths, dest, move):
        ok = fail = 0
        op = "移动" if move else "复制"
        for src in paths:
            try:
                target = os.path.join(dest, os.path.basename(src))
                if os.path.exists(target):
                    base, ext = os.path.splitext(os.path.basename(src))
                    i = 1
                    while os.path.exists(target):
                        target = os.path.join(dest, f"{base} ({i}){ext}")
                        i += 1
                if move:
                    shutil.move(src, target)
                else:
                    shutil.copy2(src, target)
                ok += 1
            except Exception as e:
                fail += 1
                self.log(f"[大文件] {op}失败: {src}: {e}", "err")
        self.parent.after(0, self._transfer_done, ok, fail, move)

    def _transfer_done(self, ok, fail, move):
        op = "移动" if move else "复制"
        self.log(
            f"[大文件] {op}完成: 成功 {ok} 个" + (f", 失败 {fail} 个" if fail else ""),
            "ok" if fail == 0 else "warn",
        )
        if move:
            for iid in list(self.tree.get_children()):
                vals = self.tree.item(iid).get("values") or []
                if len(vals) > 1 and not os.path.exists(str(vals[1])):
                    self.tree.delete(iid)

    def _delete_selected(self):
        paths = [p for p in self._get_selected_paths() if os.path.exists(p)]
        if not paths:
            return
        action = delete_action_text()
        preview = "\n".join(paths[:10])
        if len(paths) > 10:
            preview += f"\n... 以及另外 {len(paths) - 10} 个文件"
        if not messagebox.askyesno(
            "确认删除", f"将以下 {len(paths)} 个文件{action}?\n\n{preview}"
        ):
            return
        stats = delete_paths(paths)
        msg = f"[大文件] 已{action} {stats['ok']} 个"
        if stats["errors"]:
            msg += f", 失败 {stats['errors']} 个"
        if stats["skipped"]:
            msg += f", 跳过(受保护) {stats['skipped']} 个"
        self.log(msg, "ok" if not stats["errors"] else "warn")
        for iid in list(self.tree.get_children()):
            vals = self.tree.item(iid).get("values") or []
            if len(vals) > 1 and str(vals[1]) in set(paths) \
                    and not os.path.exists(str(vals[1])):
                self.tree.delete(iid)

    def _on_scan(self):
        if self.busy:
            return
        try:
            min_size_mb = int(self.min_size_var.get())
            top_n = int(self.top_n_var.get())
            path = self.path_var.get().strip()
        except ValueError:
            messagebox.showerror("错误", "最小大小和数量必须是数字")
            return
        if not path or not Path(path).exists():
            messagebox.showerror("错误", f"目录不存在: {path}")
            return

        # 解析扩展名过滤
        ext_filter = None
        ext_choice = self.ext_var.get()
        if ext_choice != "全部":
            # 解析括号里的扩展名
            try:
                inside = ext_choice.split("(", 1)[1].rstrip(")")
                ext_filter = {"." + e.lstrip(".").lower()
                              for e in inside.split(",") if e.strip()}
            except Exception:
                ext_filter = None

        # 解析时间过滤
        min_mtime = 0
        time_choice = self.time_var.get()
        if time_choice != "不限":
            years = {"近 1 年": 1, "近 2 年": 2, "近 5 年": 5}.get(time_choice, 0)
            if years:
                min_mtime = (datetime.now() - timedelta(days=365 * years)).timestamp()

        # 解析排除目录
        skip_raw = self.skip_var.get().strip()
        extra_skip = {s.strip() for s in skip_raw.split(",") if s.strip()} if skip_raw else None

        # 清空结果
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.busy = True
        self.scan_btn.config(state=tk.DISABLED)
        self.cancel_btn.config(state=tk.NORMAL)
        self.set_status(f"扫描 {path} ...", 0)
        ext_msg = f",{ext_choice}" if ext_filter else ""
        time_msg = f",{time_choice}" if min_mtime else ""
        skip_msg = f",排除 {len(extra_skip)} 个目录" if extra_skip else ""
        self.log(
            f"[大文件] 开始扫描: {path} (≥ {min_size_mb} MB{ext_msg}{time_msg},"
            f" Top {top_n}{skip_msg})", "info"
        )
        self.analyzer = Analyzer(
            log_callback=lambda *a, **kw: self.log(a[0] if a else ""),
            progress_callback=lambda *a, **kw: self.set_status(
                a[1] if len(a) > 1 else "", a[0] if a else 0
            ),
        )
        threading.Thread(
            target=self._scan_worker,
            args=(path, min_size_mb * 1024 * 1024, top_n, ext_filter, min_mtime, extra_skip),
            daemon=True
        ).start()

    def _scan_worker(self, path, min_size, top_n, ext_filter, min_mtime, extra_skip):
        try:
            results = self.analyzer.find_large_files(
                path, min_size=min_size, top_n=top_n,
                min_mtime=min_mtime,
                ext_filter=ext_filter,
                extra_skip=extra_skip,
            )
            for i, r in enumerate(results):
                tag = "even" if i % 2 else "odd"
                mtime = datetime.fromtimestamp(r["mtime"]).strftime("%Y-%m-%d %H:%M")
                self.parent.after(0, lambda r=r, tag=tag, mtime=mtime: self.tree.insert(
                    "", "end", values=(human_size(r["size"]), r["path"], mtime), tags=(tag,)
                ))
            self.log(f"[大文件] 完成,显示 {len(results)} 个", "ok")
        except Exception as e:
            self.log(f"[大文件] 扫描出错: {e}", "err")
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
    class LargeFilesPage(tk.Frame):
        """页面栈入口:包装 BigFilesTab,构造签名与旧 ui/pages 版本一致。"""

        def __init__(self, parent, core, log_fn, status_fn):
            super().__init__(parent, bg=palette.WC.BG)
            self.core = core
            self.tab = BigFilesTab(self, log_fn, status_fn)
            self.tab.parent.pack(fill=tk.BOTH, expand=True)
else:  # pragma: no cover - 无 tkinter 环境
    class LargeFilesPage:
        """无 tkinter 时的占位:导入不炸,构造即报错。"""

        def __init__(self, *_args, **_kwargs):
            raise RuntimeError("当前环境没有 tkinter,GUI 页面不可用")
