# UI_AUDIT — 文件管理大师 V1.0

> 阶段 1 产物：只读分析，未修改任何业务逻辑。
> 分析对象：`cleaner.py`（v4.0.0，5600+ 行单文件）+ `machine_profile.py`

## 1. 现有架构

| 层 | 实现 | 位置 |
|---|---|---|
| 入口 | `main()`：DPI 设置 → 无头模式分流 → 管理员检查 → GUI/CLI 兜底 | cleaner.py:5631 |
| GUI 框架 | Tkinter + ttk（Tcl/Tk 8.6），无第三方 GUI 依赖 | 全文件 |
| 主题 | `_LightTheme` / `_DarkTheme` + `WC` 全局色表 + `ThemeManager` 观察者 | cleaner.py:350-459 |
| 样式 | `make_styled_styles()` 配置 Treeview / Notebook / Progressbar / Combobox | cleaner.py:3330 |
| 通用控件 | `Card`、`wechat_button`、`wechat_optionmenu`、`ask_typed_confirmation` | cleaner.py:3424-3576 |
| 主窗口 | `MainWindow`：标题栏 / 顶部进度 / Notebook 四页 / 日志 / 状态栏 | cleaner.py:4979 |
| 扫描引擎 | `Scanner`（清理项扫描）、`Analyzer`（大文件/目录/重复） | cleaner.py:2494 / 2938 |
| 清理引擎 | `Cleaner`（并发删除、命令型清理项） | cleaner.py:2609 |
| 本机档案 | `machine_profile.py`：保护前缀、精确豁免、26 个本机清理项 | 独立模块 |
| 持久化 | `%APPDATA%\GreenCleaner\{config.json, whitelist.json, green_cleaner.log}` | cleaner.py:109-130 |
| 无头模式 | `--profile / --scan / --clean / --json / --yes` | cleaner.py:5390+ |

## 2. 现有页面与组件

Notebook 四页（均为 `Frame` 封装类，构造签名统一 `(parent, log_fn, status_fn)`）：

| 页面 | 类 | 核心能力 |
|---|---|---|
| 垃圾清理 | `CleanerTab` | 磁盘卡片、四档清理项树、全选/反选/仅安全、扫描、清理、强确认 |
| 大文件 | `BigFilesTab` | 目录/最小体积/显示条数/扩展名/时间/排除目录、Treeview、取消 |
| 文件夹大小 | `FolderSizeTab` | 目录深度、Top N、大小排行 |
| 重复文件 | `DuplicateTab` | 三级哈希（size → head → 全量 MD5）、按扩展名分组树 |

主窗口公共区域：标题栏（主题按钮 + 管理员标识）、顶部任务进度条、日志面板（级别过滤 + 清除）、状态栏。

## 3. 现有功能清单（必须全部保留）

- 四档清理项：安全 / 本机优化 / 谨慎 / 高级，默认勾选策略不同。
- 保护名单 + 精确豁免，判定顺序：扩展名保护 > 精确豁免 > 目录前缀保护。
- 回收站优先删除，`ask_typed_confirmation` 高危二次确认。
- 扫描取消、进度回调、并发删除、节流日志。
- 大文件筛选（扩展名 / 时间 / 排除目录）、重复文件三级哈希。
- 主题切换与持久化、管理员权限探测、无头 CLI 模式。
- 命令行参数：`--profile / --scan / --clean / --level / --ids / --drive / --json / --yes / --cli`。

## 4. 当前 UI 问题

| 编号 | 问题 | 影响 |
|---|---|---|
| P1 | 顶部标题栏 + Notebook 标签 + 日志 + 状态栏四层堆叠，纵向空间被压缩 | 表格可视行数少 |
| P2 | 主色为微信绿 `#07C160`，与"系统工具"气质不符，且品牌色散落在按钮/进度/选中态 | 观感偏消费级 |
| P3 | 页面用 emoji 作为导航标识（🧹📦📂🔁） | Windows 下字形不一致、缩放失真 |
| P4 | 无"概览"页，磁盘容量信息只在垃圾清理页内 | 打开后不知道全局状态 |
| P5 | 日志常驻 11 行，低价值信息占用主界面 | 挤占结果表格 |
| P6 | 设置项分散在标题栏（仅主题） | 无可发现的设置入口 |
| P7 | 间距不统一（padx=12/14/16，pady 多种组合） | 视觉节奏松散 |
| P8 | 字体混用「Microsoft YaHei UI」与 Consolas，无字号阶梯定义 | 层级不清晰 |
| P9 | 边框色 `#E5E5E5` + 卡片模拟边框 1px，浅灰底上对比不足 | 卡片边界弱 |

## 5. 建议的 UI 改造

1. 改为**侧边栏 + 内容区**的桌面应用骨架，导航项去掉 emoji，用文字 + 选中左侧色条。
2. 新增**概览页**：全部磁盘容量条、系统盘使用率、可清理体积入口、主扫描按钮。
3. 日志改为**底部可折叠抽屉**（默认收起或 6 行），避免长期占位。
4. 统一 8px 间距系统与字号阶梯，颜色令牌集中到 `ui/theme/tokens.py`。
5. 新增**设置页**：主题、管理员状态、保护规则统计、配置目录入口。
6. 主色改为专业蓝 `#2563EB`，成功/警告/危险语义色分离。

## 6. 需要修改的文件

| 文件 | 动作 |
|---|---|
| `cleaner.py` | 调色板替换；`_build_log_panel` 成功色改用 `WC.SUCCESS`；`main()` 改为启动 `ui.app.MainWindow`（旧 `MainWindow` 保留，不删） |
| `ui/**` | 新增：主题、组件、页面、应用骨架 |
| `cleaner.spec` | 新增 `collect_submodules('ui')`，否则打包后缺模块 |
| `DESIGN.md` / `UI_AUDIT.md` | 新增 |

## 7. 技术风险

| 风险 | 说明 | 处置 |
|---|---|---|
| 循环导入 | `ui` 需要 `cleaner` 的类，`cleaner.main()` 又要导入 `ui` | `ui` 不 import cleaner；由 `main()` 把当前模块对象传给 `ui.app.MainWindow(core=...)` |
| 打包漏模块 | `ui` 为运行期动态导入，PyInstaller 静态分析不到 | spec 增加 `collect_submodules('ui')` |
| 主题切换后控件残留旧色 | Tkinter 无全局换肤 | 用「旧色→新色」映射递归重着色，不重建页面（避免丢失扫描结果） |
| `Card` 依赖 `WC.CARD` 快照 | `Card.__init__` 在构造时读取颜色 | 主题切换需重着色，不能只改类属性 |
| 页面重挂载 | 4 个 Tab 类内部 `self.parent` 是独立 Frame | 侧边栏切换时只 `pack/forget` 该 Frame，不重建实例 |
| 删除语义 | 已有回收站优先 + 强确认 | 本次不改任何删除路径 |
