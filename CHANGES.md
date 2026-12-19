# CHANGES — UI 重做修改文件清单

> 本次改造目标：在保留全部清理/扫描/删除语义的前提下，将旧版「标题栏 + Notebook 四页 + 常驻日志」重做为「侧边栏 + 页头 + 页面栈 + 可折叠日志抽屉」的桌面应用骨架。

## 1. 修改的既有文件

| 文件 | 改动 |
|---|---|
| `cleaner.py` | ① `_LightTheme` / `_DarkTheme` 主色由微信绿 `#07C160` 改为专业蓝 `#2563EB`，补齐 `SUCCESS` 及 `LOG_BG / LOG_FG / ENTRY_BG / TREE_HEAD / TREE_ODD / TREE_EVEN / PROGRESS_TROUGH` 令牌；② `WC` 同步补齐上述属性；③ 日志成功色 `WC.GREEN` → `WC.SUCCESS`；④ `main()` 优先启动 `ui.app.MainWindow(core=sys.modules[__name__])`，失败时回退旧 `MainWindow` |
| `cleaner.spec` | `pathex` 由 `[]` 改为 `[SPECPATH]`；`hiddenimports` 增加 `*collect_submodules('ui')`，确保 `ui` 包打入 exe |
| `build.bat` | 构建临时目录同步复制 `machine_profile.py` 与 `ui/` 目录 |

## 2. 新增 UI 包（`ui/`）

| 文件 | 职责 |
|---|---|
| `ui/__init__.py` | 包标记 |
| `ui/theme/tokens.py` | 8px 间距栅格、字号阶梯、侧边栏/页头尺寸常量 |
| `ui/theme/styles.py` | ttk 样式（Treeview / Progressbar / Combobox），每次调用从 `core.WC` 取色 |
| `ui/theme/recolor.py` | 主题切换递归重着色：快照后统一改写、支持 `selectcolor`、ttk.Treeview tag、组件自刷新钩子 |
| `ui/components/buttons.py` | `make_button`（primary / secondary / ghost / danger），配色动态读取 `core.WC`，悬停不闪回旧色 |
| `ui/components/cards.py` | `Card` / `MetricCard` / `SectionTitle` |
| `ui/components/sidebar.py` | 208px 侧边栏导航，无 emoji，选中左侧 3px 主色条 |
| `ui/components/header.py` | 64px 页头：标题 + 副标题 + 右侧操作区 |
| `ui/components/progress.py` | 底部任务进度条 + 百分比 |
| `ui/components/log_panel.py` | 可折叠日志抽屉（默认收起，6 行，级别过滤 + 清空） |
| `ui/components/dialogs.py` | 确认 / 强确认 / 提示对话框封装 |
| `ui/pages/overview.py` | 概览页：系统盘可用/已用/使用率指标卡、全部磁盘列表、主扫描入口 |
| `ui/pages/junk_files.py` | 封装引擎既有 `CleanerTab` |
| `ui/pages/large_files.py` | 封装引擎既有 `BigFilesTab` |
| `ui/pages/folder_size.py` | 封装引擎既有 `FolderSizeTab` |
| `ui/pages/duplicate_files.py` | 封装引擎既有 `DuplicateTab` |
| `ui/pages/settings.py` | 设置页：主题切换、权限状态、保护规则统计、配置目录、版本 |
| `ui/app.py` | `MainWindow`：侧边栏 + 页头 + 页面栈 + 日志抽屉 + 状态栏；主题切换与持久化；Ctrl+1~6 切换页面，F5 刷新 |

## 3. 新增文档

| 文件 | 内容 |
|---|---|
| `UI_AUDIT.md` | 阶段 1 只读审计：现有架构、功能清单、UI 问题、改造建议、技术风险 |
| `DESIGN.md` | 阶段 2 设计系统：颜色/字体/间距令牌、组件规格、布局结构、页面规格、交互规范、禁止项 |
| `CHANGES.md` | 本文件：修改文件清单 |

## 4. 视觉 QA 修复记录（2026-12-17）

| 问题 | 修复 |
|---|---|
| `recolor_tree` 对 `bg`/`background`、`fg`/`foreground` 别名边改边读，导致颜色被链式映射两次（页头标题变 `#334155`） | 改为先快照全部颜色选项，再统一计算并写入 |
| 复选框 `selectcolor` 不在重着色选项列表，深色模式下仍为白底 | `_OPTIONS` 增加 `selectcolor` |
| `ttk.Treeview` 的 `odd` / `even` / `group` / `file` tag 颜色切换主题后不更新 | 新增 `_recolor_treeview`，按 tag 读取并映射背景/前景色 |
| 按钮悬停回调闭包捕获构造时旧色，切换主题后悬停闪回旧色 | 悬停/离开/刷新时动态读取 `core.WC` 调色板，并通过 `_wc_refresh` 接入 `recolor_tree` |
| 浅色 `CARD` 与 `LOG_BG` 同为 `#FFFFFF`，纯色值映射无法区分，深色下日志框底色偏差 | `toggle_theme` 中对日志框显式设置 `LOG_BG / LOG_FG` |

## 5. 验证记录

- 视觉 QA（`qa_visual`）：6 页切换、浅→深→浅主题切换、主按钮颜色与悬停、Treeview tag、日志框背景全部通过。
- 功能冒烟（`qa_smoke`，只扫描不清理）：
  - 垃圾清理扫描完成，106 项结果
  - 大文件扫描完成，62 行结果
  - 文件夹大小扫描完成，50 行结果
  - 重复文件扫描完成，4 行结果
- 打包：`dist/C_Cleaner.exe` 由 PyInstaller 重新生成，桌面快捷方式 `C盘清理工具.lnk` 指向该 exe。

## 6. V1.0 集成 MyFileManager 与改名（2026-12-19）

### 改名
- `APP_NAME = "文件管理大师"`，`APP_VERSION = "1.0"`；窗口标题、侧边栏、设置页、CLI、确认弹窗统一显示 `V1.0`。
- 构建产物改为 `dist/文件管理大师V1.0.exe`；`cleaner.spec`、`build.bat`、`打包.bat`、`运行.bat` 同步更新。
- 桌面快捷方式改为 `文件管理大师V1.0.lnk`。

### 功能合并
| MyFileManager 功能 | 处理方式 |
|---|---|
| 文件夹同步（单向 A→B / B→A、双向、忽略规则、暂停/继续/停止） | 新增 `ui/pages/folder_sync.py` + `file_sync.py`，并加入目录差异比较、按行复制、双侧打开 |
| 相同文件比对（跨文件夹按内容查找） | 新增 `ui/pages/find_same.py`，复用 `SyncEngine.find_same_files`；补哈希函数导入与进度通知 |
| 重复文件查找 | 合并复用现有 `DuplicateTab`，不重复实现 |
| 大文件扫描 | 复用 `BigFilesTab`，右键新增批量复制、移动、移入回收站 |
| 文件夹大小分析 | 复用 `FolderSizeTab`，右键新增批量复制、移动、移入回收站 |
| 批量复制/移动/删除 | 大文件与文件夹大小页统一支持，复制/移动后台线程执行并自动避免重名覆盖；删除进回收站 |

### 安全与边界
- 同步删除改为逐文件/空目录处理，支持注入删除回调；界面层回调固定走回收站，失败不回退永久删除。
- 同步删除遇到忽略文件、未扫描到的新文件或非空目录时保留目录，不递归清空。
- 文件夹批量移动/复制拒绝把目录移动到自身或其子目录；相同文件页默认确认后才删除，并支持单侧删除。
- 大文件页与文件夹大小页批量删除后，仅移除已成功进入回收站的条目。

### 文件变更
- 新增：`fm_utils.py`、`file_sync.py`、`ui/pages/folder_sync.py`、`ui/pages/find_same.py`
- 修改：`cleaner.py`、`ui/app.py`、`ui/components/sidebar.py`、`ui/pages/settings.py`、`cleaner.spec`、`build.bat`、`打包.bat`、`运行.bat`、测试与文档
- 验证：`tests/test_all.py` 71 项通过；`tests/test_functional.py` 98 项通过；八页界面冒烟（含同步、差异复制、相同文件比对及批量操作）通过。
