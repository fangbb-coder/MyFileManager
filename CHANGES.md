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

## 7. 设置页「关于本软件」（2026-12-19）

- `ui/pages/settings.py` 底部新增「关于本软件」区块：邮箱 `myopenclaw@163.com`、GitHub 仓库地址（蓝色可点击，`webbrowser.open` 打开）。

## 8. 通用版改造：多磁盘清理 + 去「本机专用版」（2026-12-19）

### 去掉「本机专用版」定位
- README 标题从「文件管理大师 V1.0 · 本机专用版」改为「文件管理大师 V1.0」，定位改为通用工具。
- 「本机专属」档位更名为「**本机优化**」（通用缓存规则，默认勾选），UI 分组标题、清理项标签、确认弹窗、设置页统计、CLI 输出同步改词。
- 「本机档案」在文档中改称「规则档案」，说明其可整体关闭或替换；`machine_profile.py` 缺失时自动降级为通用模式（该能力此前已具备）。

### 引擎层多磁盘支持
| 改动 | 说明 |
|---|---|
| `cleaner._SYSTEM_DRIVE` | 系统盘常量（读 `SystemDrive` 环境变量） |
| `cleaner.normalize_drive(drive)` | 盘符归一化：`d` / `D:` / `D:\` → `D` |
| `cleaner.list_drives()` | 用 `GetDriveTypeW` 枚举可写盘，排除光驱与不存在的盘符 |
| `cleaner.remap_drive_path(path, drive)` | 系统盘绝对路径 → 目标盘；`%TARGET_DRIVE%` 占位符替换；含 `%` 的用户级路径不重映射 |
| `cleaner.expand_path(p, drive)` / `cleaner.expand_glob(p, drive)` | 展开时带上盘符重映射；`expand_glob` 统一三处通配符展开逻辑 |
| `Scanner(drive=)` / `Cleaner(drive=)` | 扫描与删除共享同一目标盘，保证「看到的」和「删的」一致 |
| `_scan_wild_temp` / `_scan_app_cache` / `_scan_keep_newest` | 新增 `drive` 参数，路径按目标盘解析 |
| `_target_is_system_only(target)` | command 类型（组件存储 / 休眠 / 卷影 / cleanmgr）判定为仅系统盘生效 |
| `empty_recycle_bin(drive)` / `get_recycle_bin_size(drive)` | 回收站操作限定到指定盘 |

### 界面层
- 垃圾清理页顶部新增「目标磁盘」下拉框（`wechat_optionmenu`），默认系统盘，切换后自动清空上次扫描结果并刷新磁盘信息。
- 选非系统盘时：系统级命令项自动跳过并在日志中说明；回收站只清目标盘；确认弹窗显示目标磁盘。
- 概览页盘符枚举改用 `core.list_drives()`（与引擎一致，排除光驱）。
- `wechat_optionmenu` 增加 `_wc_refresh` 钩子，主题切换后下拉框配色正确。

### 命令行
- 新增 `--drive D`：指定目标磁盘（`D` / `D:` 均可），与 GUI 行为一致；`--json` 输出增加 `drive` 字段。

### 测试
- `tests/test_machine_profile.py` 新增 4 项：盘符归一化、系统盘路径重映射、用户级路径不重映射、非系统盘跳过系统级命令项；GUI 冒烟断言改为「本机优化」分组。
- 验证：`tests/test_all.py` 71 项通过；`tests/test_functional.py` 98 项通过；`tests/test_machine_profile.py` 28 项通过；八页界面冒烟通过。

## 9. 去掉 UAC 提权 + 盘符切换联动 + 引擎 bug 修复（2026-12-19）

### 去掉启动时的 UAC 弹窗
- `cleaner.spec`：`uac_admin=True` → `False`。启动不再弹 UAC —— 用户级清理（临时文件 / 浏览器缓存 / 开发工具缓存）本来就不需要管理员权限，强制提权是通用工具最招人烦的行为。
- `main()`：非管理员时的提示从「⚠ 无法访问系统目录」改为「ℹ 用户级清理可正常执行，高级系统操作需提权」，不再拦截 GUI 启动。
- 清理流程补权限校验：非管理员勾选系统级操作时，**提前剔除并弹窗列名**（而不是让用户一路确认完才失败）。
- 还原点失败的处理分支按权限区分：管理员 + 高级项失败 → 中止；非管理员 → 降级为警告，受保护文件按权限不足逐个跳过。
- 设置页「运行状态」补充提权提示（`HintLabel`），侧边栏与设置页的权限文案同步改为「管理员（可执行高级系统操作）」/「普通权限（高级系统操作需提权）」。

### 盘符切换联动（此前完全失效）
- **根因**：`tk.OptionMenu` 不会触发 `<<OptionMenuVarChanged>>` 虚拟事件（实测只走 `StringVar` 的 write trace），所以 `self.drive_menu.bind("<<OptionMenuVarChanged>>", ...)` 从未执行过 —— 用户选盘后容量/已用/使用率/进度条全都不变。
- 修复：改用 `self.drive_var.trace_add("write", ...)` 监听变量变化。
- `_refresh_disk()` 补「磁盘不可读」分支：清空残留显示（总容量 / 已用可用 / 进度条 / 使用率），避免显示上一个盘的数字。
- `_on_drive_changed()` 的日志文案修正（原来输出 `{drive}: 盘`）。

### 引擎 bug 修复（复核时发现）
| Bug | 影响 | 修复 |
|---|---|---|
| `expand_glob` 不展开环境变量 | **18 个清理项永远扫到 0 字节**（Gradle / JetBrains / Firefox / Windows Store / iconcache / winget 等）—— 父目录判断落在字面量 `%USERPROFILE%` 路径上 | 先 `expandvars` + `expanduser`，再逐段展开 |
| `expand_glob` 只处理最后一段通配符 | 父目录本身带 `*` 的路径（`...\Microsoft.WindowsStore_*\LocalCache`）扫不到 | 改为逐段 glob，父目录带通配也能命中 |
| `calculate_dir_size` 对单文件调 `iterdir()` | 单文件目标（`iconcache_*.db` / `setupapi.dev.log` / `MEMORY.DMP`）抛 `NotADirectoryError` 被吞掉，体积永远报 0 | 增加 `path.is_file()` 分支，直接返回 `stat().st_size` |

> 修复前后实测对比：`icon_cache` 从 0 B / 0 文件 → 7,446,986 B / 16 文件；`inf_logs` 从 0 B → 6,124,960 B。

### 并发与一致性
- **扫描/清理期间锁死盘符选择**（`_set_drive_enabled`）。不锁有两个真实故障：
  1. 扫描进行中切盘 → 扫描线程还在写旧盘结果，`_scan_done` 回来后把旧盘结果灌进新盘界面
  2. 清理进行中切盘 → `Cleaner` 实例固化了旧盘，但回收站清空用界面上的新盘，盘符对不上
- `_scan_done()` 增加一致性校验：扫描盘与当前盘不一致时直接丢弃结果并提示重新扫描（UI 锁只是尽力而为，这里是第二道防线）。
- 扫描启动异常时也会恢复盘符选择，避免控件永久禁用。

### 测试
- `tests/test_all.py` 新增 1 项：`cleaner.spec` 必须为 `uac_admin=False`（防止回退成强制提权）。
- `tests/test_machine_profile.py` 新增 7 项回归：含环境变量的通配路径能展开、多级通配路径能展开、单文件体积统计正确、单文件清理项报出真实体积、选盘后磁盘信息跟着变、不可读盘清空显示、扫描期间锁死盘符选择。
- 验证：`tests/test_all.py` 72 项通过；`tests/test_functional.py` 98 项通过；`tests/test_machine_profile.py` 35 项通过；八页界面冒烟通过；打包后 exe 实测启动无 UAC、窗口标题正常、盘符切换联动正常。

## 10. 清理项分组全选 + 目录比较/双侧复制（2026-12-19）

### 清理页：分组级全选 / 反选
- **需求**：谨慎与高级档原先没有分组级全选，只能一个一个勾。
- 实现：`CleanerTab._render_section_header()` 增加 `levels` 参数，标题行右侧渲染「全选 / 反选」两个幽灵按钮。
- 新增 `CleanerTab._group_target_ids(levels)`：按档位取清理项 id，**只作用于本组**，不影响其他档位。
- 新增 `CleanerTab._set_group_checked(levels, value)`：`value=True` 全选，`value=None` 反选（`1 - 当前值`）。
- 四个分组（安全 / 本机优化 / 谨慎 / 高级）都带上了组内全选；高级组折叠状态下按钮常驻标题行。
- 勾选状态新增 `IntVar` write trace → `_on_check_changed()` → `_update_cleanable_summary()`，组内全选后「可清理空间」立即刷新（原先只有扫描/清理结束才更新）。

### 文件夹同步页：只看不改 + 双侧复制
| 改动 | 说明 |
|---|---|
| 「比较两文件夹（只看不改）」按钮 | 独立于「执行同步」的比较入口，**只读**，不写任何文件 |
| 差异表新增 A / B 双侧标记列 | 表头加 `sel_a` / `sel_b` 两列，点单元格打 `✓`；「标记全部 A 侧 / B 侧 / 清除标记」批量操作 |
| 「复制到右边（A → B）」「复制到左边（B → A）」 | 取代原「复制所选 A→B / B→A」；**优先按双侧标记取源**，无标记时退回表格行选中 |
| 复制后自动刷新差异 | `_copy_diff_done()` → `_run_compare()` 重新比较并重绘，刚复制的文件状态立刻变「相同」 |
| 「按内容比对（MD5，较慢）」开关 | 关闭时按 size+mtime 判定；开启后按 MD5 判定，能识别「同大小不同内容」 |
| 「执行同步（按上方所选模式）」 | 明确语义：比较看差异 → 选模式 → 再执行同步 |

- 按钮状态统一由 `_set_controls_enabled(enabled)` 管控，忙碌期间（比较/复制/同步）全部写操作按钮禁用，避免并发触发。
- 比较前增加「两文件夹互相包含」检查（此前只有「不能相同」），防止把父目录当子目录比较。

### 引擎：`SyncEngine.compare_directories` 增加 `compute_hash`
- 签名新增 `compute_hash: bool = False`。
- 默认行为不变（size + mtime 判定）。
- `compute_hash=True` 时按 MD5 判定，且**不看修改时间** —— 同一份文件被改过时间戳但内容未变，应判为「相同」而不是「不同」。

### 测试
- 新增 `tests/test_folder_compare.py`（27 项）：分组档位完整性、谨慎/高级分组互不串扰、只比较不写文件、四种差异状态识别、哈希模式判定、忽略规则生效、复制后差异状态自动同步、B → A 反向复制。
- 验证：`tests/test_all.py` 72 项通过；`tests/test_functional.py` 98 项通过；`tests/test_machine_profile.py` 35 项通过；`tests/test_folder_compare.py` 27 项通过；GUI 冒烟通过（分组全选只影响本组、「只比较不操作」不产生任何写操作、复制后差异表自动刷新）。

## 11. 目录比较重做为 Beyond Compare 风格（2026-12-19）

### 背景
上一版的比较是**扁平文件清单 + A/B 双侧标记列**，与 Beyond Compare 的目录树体验差距明显：看不到目录层级、无法展开折叠、没有状态配色、没有过滤排序、没有右键菜单。

### 新增引擎：`dir_compare.py`
| 接口 | 说明 |
|---|---|
| `compare_trees(dir_a, dir_b, ignore_patterns, compute_hash, ignored_paths)` | 递归扫描两侧，产出**目录树**（`DirEntry`），含目录节点、错误计数、子树差异计数 |
| `summarize(entry)` | 各状态文件计数 |
| `compare_text_files(a, b)` | 文本**行级 diff**（difflib），返回 equal/add/del 标记序列与增删行数 |
| `compare_binary_files(a, b)` | 二进制**字节级差异**，返回首个差异偏移与差异字节数 |
| `is_text_file(path)` | 粗判文本 / 二进制（含 NUL 判二进制，支持 GBK） |

`Status` 枚举：`same` / `different` / `only_a` / `only_b` / `error`。

### 准确性修正（关键）
- **判定默认改为 MD5**。原「大小 + 修改时间」会漏判「同一秒内写出的同大小文件」—— 实测两个 3 字节文件 mtime 完全相同却内容不同，被误判为「相同」。现在 `compute_hash=True` 是默认值，「按内容(MD5,准)」开关只用于在超大目录上换速度。
- 哈希模式下**不看修改时间戳** —— 同一份文件被改过时间但内容未变，应判为「相同」。
- 目录节点状态由子项汇总：任一子项不同 → 该目录标记为「内容不同」，并在状态列显示子树差异数。
- `ignore_patterns` 允许直接传字符串（此前只接受 list，传字符串会让 `should_ignore_file` 静默失效，导致忽略规则形同虚设）。
- 比较前校验增加「左右目录不能互相包含」（此前只校验「不能相同」）。

### UI 重做：`ui/pages/folder_sync.py`
按 Beyond Compare 五区结构重写：

| 区域 | 内容 |
|---|---|
| A 顶部工具栏 | 开始比较 / 重新扫描 / 展开全部 / 折叠全部 / 显示全部文件 · 仅显示差异 / 文件同步；次级行放差异类型、对象、名称、排序、判定依据五个过滤控件 |
| B 左右路径栏 | 左右各一个路径框 + 浏览 + 「⇄ 交换」按钮 |
| C 核心比较区 | 三列对齐（左侧 A / 状态 / 右侧 B）+ A 大小 + B 大小；目录树可展开折叠；状态配色（相同灰 / 不同橙加粗 / 仅左蓝 / 仅右绿 / 错误红） |
| D 底部统计栏 | 总文件数 / 相同 / 仅左侧 / 仅右侧 / 内容不同 / 错误 |
| E 右键菜单 | 打开文件、打开所在目录、查看文件属性、比较文件内容、复制到左侧、复制到右侧、删除文件、忽略此文件、重新比较 |

- 过滤与排序：差异类型（全部 / 仅左 / 仅右 / 内容不同 / 相同 / 错误）、对象（全部 / 仅文件 / 仅目录）、名称关键字、排序（名称 / 大小 / 状态）。
- 「仅显示差异」与「差异类型 = 相同」互为覆盖关系：显式选「相同」时视为显式请求，不被显示模式屏蔽。
- 复制支持**目录递归合并**（同名目录合并、同名文件覆盖）。
- 删除走回收站（`move_to_recycle_bin`），删除后自动重新比较。
- 「忽略此文件」把相对路径加入忽略集合，重跑比较时生效。
- 内容比较：文本走行级 diff 弹窗（左删右增并排），二进制显示首个差异字节偏移与差异字节数。
- 复制 / 删除 / 忽略 / 同步完成后**一律自动重新比较**，差异状态即时同步。

### 打包
- `cleaner.spec` hiddenimports 增加 `dir_compare`。

### 测试
- 新增 `tests/test_dir_compare.py`（46 项）：目录树结构、四种差异状态、子树统计、哈希模式判定、忽略规则（文件 + 目录）、手动忽略、空目录、不存在目录、比较无写副作用、文本行级 diff、二进制字节 diff、文本/二进制判定、复制后差异同步。
- 验证：`tests/test_all.py` 72 项；`tests/test_functional.py` 98 项；`tests/test_machine_profile.py` 35 项；`tests/test_folder_compare.py` 27 项；`tests/test_dir_compare.py` 46 项；GUI 冒烟通过（统计正确、展开全部、显示全部/仅差异切换、目录递归复制）。

## 12. 只读审查缺陷修复（2026-12-30）

> 来源：一份对 `fangbb-coder/MyFileManager` 的只读审查报告（P0/P1/P2/P3 共 30+ 项）。
> 本轮把报告中列出的缺陷全部修复，并按报告建议把引擎与 GUI 物理分离。

### 12.1 P0 —— 数据安全

| 缺陷 | 修复 |
|---|---|
| **界面宣称「删除进回收站」，垃圾清理实际永久删除** | 新增 `DeletePolicy(RECYCLE/PURGE)`，`DELETE_POLICY_DEFAULT = RECYCLE`；新增唯一删除入口 `delete_path()`，所有删除链路（Cleaner / 同步 / 比较页 / 重复页 / 大文件页）统一走它。界面文案改由当前策略派生（`ui/components/policy_text.py`），不再出现与行为不符的承诺 |
| **`%ROAMING%` 占位符未定义，7 条保护前缀静默失效** | `machine_profile.expand()` 增加 `_PLACEHOLDER_ALIASES`（ROAMING→APPDATA，大小写不敏感）；新增 `validate_profile()`；`all_targets_valid()` 增加「展开后不得残留 `%`」的启动断言 —— 规则写错会在启动时报错，而不是静默删数据 |
| **「同时清空回收站」无超时死锁** | 改为「先建 Event 与结果位 → 再 `after(0)` 投递 → `wait(timeout=180)`」，超时则记警告并继续清理，界面不再卡死 |

### 12.2 P1 —— 高风险

| 缺陷 | 修复 |
|---|---|
| CLI / 无头模式绕过白名单，高级项无强确认与还原点 | 新增 `prepare_session()`（GUI 与 CLI 共用）：两侧都加载并 sanitize 白名单；高级项默认不执行，需显式 `--allow-advanced` 且为管理员；新增 `--dry-run`、`--recycle/--purge` |
| 同步引擎缺源目录校验，可能清空目标目录 | 新增 `_validate_sync_roots()`（isdir + 可读 + 同目录）；`_scan_files()` 改为返回 `(files, errors)`，源目录不存在或扫描出错时 `sync_delete` 一律中止 |
| 同步删除误删「源端读不到」的文件 | 读取失败计入 `errors`，`sync_delete` 仅在 `errors == 0` 时执行，否则降级为只报告差异 |
| `copy_file` 覆盖前先删目标，失败即丢原文件 | 改为同目录临时文件 → `os.replace()` 原子替换，失败时原目标完好 |
| `cleaner.py` 模块级 Tk 类导致引擎无法在无 GUI 环境导入 | 引擎物理拆分为 `engine/` 包（12 模块），零 tkinter 依赖；`cleaner.py` 薄壳化为启动入口 + Tk 界面（6756 → 2895 行） |

### 12.3 P2 —— 正确性 / 性能 / 一致性

- **扫描值与清理值不一致**：新增 `should_clean()` / `is_path_blocked()`，扫描与清理共用同一判定。目录不再因「含受保护子项」被整体跳过（那正是 `.env` 同目录临时文件删不掉的原因），改为逐文件判定。
- **删除量统计虚高**：`_delete_collected` / `safe_remove_dir` / `_safe_remove_dir_with_whitelist` 改为删除后复核，按真实体积差额报告；`removed` 统一为**文件数**（回收站整目录删除也按包含的文件数计）。
- **目录联接重复遍历**：新增 `_is_reparse_dir()`，三处 scandir 循环均跳过 junction / 重解析点。
- **后台线程直接操作 Tk 控件**：`MainWindow._log / _set_status / _clear_log` 经 `_run_on_main()` 转投主线程。
- **日志面板折叠时丢弃全部日志**：改为始终写入内存缓冲（上限 2000 行），展开时回放；折叠时以徽标提示 warn/err 数量。
- **目录比较性能与编码回退**：二进制比较改为整块 `bytes ==` 判定后再定位差异块（并修掉「一长一短但公共部分相同被判一致」的漏判）；`_read_text` 改为 utf-8 严格 → gbk 严格 → latin-1 兜底（原实现是死代码，GBK 文件全成乱码）；`compare_trees` 增加 `cancel_event` 与分批进度；超大文本（>2MB）跳过行级 diff。
- **重复文件页可整组删光**：删除前按组校验，整组全选时强提示且默认取消。
- **相同文件页「删除选中行（两侧）」语义危险**：拆为「删除 A 侧选中」/「删除 B 侧选中」（回收站，可反悔）与次要位置的「删除此组两侧…」（两道确认 + 输入 DELETE + PURGE）。
- **批量回收站部分失败返回 0 成功**：改为逐条 `os.path.exists` 复核，返回真实成功集合。

### 12.4 P3 —— 细节

- `_SHFILEOPSTRUCTW.fAnyOperationsAborted` 由 `c_bool` 改为 `c_int`（Win32 是 4 字节 BOOL）。
- 清理空目录时不再 `rmdir` 目标目录本体（`remove_root` 默认 False）。
- 同一 target 内按规范化路径去重（`%TEMP%` 与 `%LOCALAPPDATA%\Temp` 常指向同一目录）。
- `_SKIP_DIRS` 补入 `.git .svn .hg node_modules __pycache__ .venv`，`_should_skip_dir` 真正生效。
- 删除未使用的 `import gc`。
- `protect_prefixes()` / `allowlist_paths()` 改为带源列表 key 的 `lru_cache`（热路径不再每次重新展开 20+ 条）。
- 同步判定 mtime 容忍 2 秒（FAT / 网络盘精度）；双向冲突不再静默覆盖，生成 `.conflict` 副本；`stop()` 先记日志再关开关。

### 12.5 架构：引擎与 GUI 分离

- 新增 `engine/`（12 模块）：`targets / scanner / cleaner / fs_ops / winapi / analyzer / session / cli / disk / constants / profile`。
- 判定标准：`python -c "import sys; sys.modules['tkinter']=None; import engine"` 成功，且 `engine/**/*.py` 无任何 tkinter 导入、无模块级 `ctypes.windll`。
- `cleaner.py` 改为薄壳：逐符号从 engine 导入（不用 `*`），保留全部 Tk 界面与启动入口。
- `DELETE_POLICY` 等运行期可变的引擎状态通过模块级 `__getattr__` 动态转发到 `engine.targets` —— 修复薄壳化引入的快照问题（此前 UI 切换到「永久删除」后引擎仍走回收站）。

### 12.6 测试

| 套件 | 结果 |
|---|---|
| `test_all.py` | 72 / 0 |
| `test_functional.py` | 98 / 0 |
| `test_machine_profile.py` | 35 / 0 |
| `test_folder_compare.py` | 27 / 0 |
| `test_dir_compare.py` | 46 / 0 |
| `test_sync_safety.py`（新增 92 项） | 92 / 0 |
| `test_engine_import.py`（新增 16 项） | 16 / 0 |
| `test_ui_components.py`（新增 135 项） | 135 / 0 |
| `test_ui_pages.py`（新增 50 项，替身 core） | 50 / 0 |
| `smoke_ui_pages_real_core.py`（新增 17 项，真引擎八页冒烟） | 17 / 0 |

静态断言类用例改为扫描「cleaner.py + engine/」的合并源码，mock 目标按 `obj.__module__` 动态定位 —— 实现搬家后不再误报。


