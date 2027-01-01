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


## 12. P0 缺陷修复（第 1 批，2026-12-25，按 QA 复审返工）

### 12.1 修复项

| 编号 | 缺陷 | 修复 |
|---|---|---|
| P0-1 | 清理引擎用 `unlink()` / `rmtree()` 永久删除，与「默认移入回收站，可恢复」的界面承诺不一致 | 新增唯一删除入口 `cleaner.delete_one` / `delete_many`（`DeletePolicy` / `DeleteResult` / `DeleteContext`）；默认 `RECYCLE`，`PURGE` 只在**当次运行**显式切换；保护名单、盘符根、网络共享根、系统关键目录全部在入口内强制校验；`delete_path` / `delete_paths` 保留为兼容包装 |
| P0-2 | 非标准变量 `%ROAMING%` 导致 7 条保护前缀与 6 个本机项静默失效 | 规则源头改写为 `%APPDATA%`（语义等价），删除别名机制；模块加载时硬校验变量名/路径形态/`keep_pattern`，未知变量直接 `raise ValueError`；`is_protected` 支持注入参数，任何异常返回 `True` |
| P0-3 | 「同时清空回收站」事件创建顺序错误导致后台线程永久 `wait` | `_request_recycle_empty` 先建 `threading.Event` 再 `after(0, ...)`，等待带 `_RB_CONFIRM_TIMEOUT` 超时，`finally` 的 `_clean_done` 一定执行 |

### 12.2 复审问题逐条整改

| 复审编号 | 整改结果 |
|---|---|
| N1 | `machine_profile.py` 14 处 `%ROAMING%` 全部改为 `%APPDATA%`；`ENV_ALIASES` / `resolve_var` 别名方案已删除；`--profile` 与 README 示例均不再出现旧变量名 |
| N2 | `validate_rules()` 在模块加载时执行：未知变量 → `ValueError`（带条目编号）；`strict_env=True` 时合法但本机解析不出也报错（Windows 口径） |
| N3 | `delete_block_reason` 整体包 `try/except`，异常 → 返回「保护判定失败(保守)」+ WARNING，绝不冒泡 |
| N4 | `_NullProfile.is_protected` 返回 `True`（保守模式），`profile_conservative()` 暴露给 CLI/GUI：启动打印告警、UI 顶部常驻横幅、高级项（GUI 与 `--clean` 两处）一律剔除 |
| N5 | `mp.is_protected(path, *, prefixes=None, allowlist=None)`；缓存键 = (前缀元组, 豁免元组, 相关环境变量取值) |
| N6 | 入口补齐 `DeletePolicy` / `DeleteResult(method, freed, recycled, ...)` / `DeleteContext(dry_run)` / `delete_one` / `delete_many`；`method` 取 `recycle|purge|skipped|blocked` |
| N7 | `cleaner.py` 的 `hiber.unlink()` 删除：改为执行 `powercfg /h off` 前记录体积、命令成功后回读存在性，系统自己回收；`fm_utils.delete_file/delete_directory` 删除；`copy_file` 改为「临时文件 + `os.replace`」原子覆盖（同时消掉先删后拷的数据丢失风险） |
| N8 | 空路径 / 盘符根 / UNC 共享根 / `C:\Windows`、`System32`、`SysWOW64`、`Program Files`、`Program Files (x86)`、`ProgramData` 及其受禁子树一律 `blocked`；`C:\Windows\Temp` 等真垃圾目录不误伤 |
| N9 | 入口白名单只做并集（`_entry_whitelist`），传 `{}` 无法削弱 `.env` 等默认保护；回收站模式删目录时逐子项校验，受保护子项保留并计入 `skipped`，其余批量入回收站后自底向上清理空目录 |
| N10 | 统计口径分离：`freed` 仅 PURGE 成功（回读确认后）累加，回收站模式记 `recycled`；清理日志与完成弹窗写明「已移入回收站，请清空回收站以真正释放空间」 |
| N11 | 永久删除不跨会话记忆：`set_delete_mode` 只改内存，启动固定 `RECYCLE`；设置页说明「该选择只在本次运行有效」 |
| N12 | 699 行脚本式测试改为 unittest：新增 `tests/__init__.py`、`tests/static/test_single_delete_entry.py`（AST 门禁），`test_p0_fixes.py` 重写为 30 个 `TestCase`；三个脚本式套件包进 `main()`，`python -m unittest discover -s tests -t .` 可一次跑通 |

### 12.3 统一删除入口接口

```python
class DeletePolicy(str, Enum):      RECYCLE = "recycle"; PURGE = "purge"
@dataclass DeleteResult:            path, ok, method, freed, recycled, removed, skipped, errors, reason
@dataclass DeleteContext:           whitelist, profile, drive, dry_run, log

delete_one(path, *, policy=None, ctx=None) -> DeleteResult     # 唯一入口
delete_many(paths, *, policy=None, ctx=None) -> list[DeleteResult]
delete_path(...) / delete_paths(...)                           # 兼容包装(返回 dict)
```

判定顺序：**空路径/盘符根/系统目录 → `PROTECTED_NAMES` → 本机保护前缀 → 白名单（并集）→ 策略**；
任一环节异常 → 受保护（fail-closed）；`method=blocked` 的条目不会产生任何文件操作。

### 12.4 先红后绿证据

**红（上一版代码 `git archive HEAD` + 本批新测试）**

```
$ python -m unittest tests.test_p0_fixes          # 41 个用例
Ran 41 tests ... FAILED (failures=22, errors=1)
  FAIL  HardBlockNormalizationTests（C:/Windows/../Windows/System32/x.dll、\\?\C:\Windows\...
        等 12 个变体未归一化 → 未被拒绝）
  FAIL  HardBlockNormalizationTests.test_legit_targets_not_blocked（8 个既有清理目标被误封）
  FAIL  CleanTargetsStillWorkTests（dx_shader / wer_reports / defender_* / bitlog 永久 0 删除）
  FAIL  ProfileValidationTests.test_invalid_roots_rejected / test_no_phantom_supports_field
  ERROR ConservativeBannerTests（旧实现横幅在 row=3,且无 profile_diagnostic）

$ python -m unittest tests.static.test_single_delete_entry   # 5 个用例
Ran 5 tests ... OK
  （上一版已是单入口;dist 断言在非 git 目录自动跳过,故为 0 失败）
```

**绿（本批代码）**

```
$ python -m unittest discover -s tests -t .       # 含 static 门禁
Ran 49 tests ... OK

$ python tests/test_all.py            === 69 passed, 3 failed ===
$ python tests/test_functional.py     通过: 94    失败: 2
$ python tests/test_machine_profile.py === 30 passed, 5 failed ===
$ python tests/test_folder_compare.py 通过: 26~27 失败: 0~1(不稳定,见下)
$ python tests/test_dir_compare.py    通过: 46    失败: 0
```

剩余失败项均为 Linux 沙箱限制：`ctypes.windll` 缺失（2 个 GUI 用例）、`get_disk_usage` 需要真实 C 盘（1 个）。

**`test_folder_compare` 是已知不稳定用例**（「识别内容不同」依赖文件时间戳）：三次实测分别为 27/0、26/1、26/1，
不得把 27/0 当作稳定结论；本批未改动用例本身，结论以「26~27 通过 / 0~1 失败」记录。

### 12.5 Windows 实测记录

**状态：未执行。** 本次返工只在 Linux 沙箱完成（无法启动 GUI / 无 `SHFileOperationW`），
以下实测项需要在 Windows 10/11 上补做，结论不得由 Linux 结果代替：

| 编号 | 实测项 | 判定标准 | 状态 |
|---|---|---|---|
| W1 | 垃圾清理后文件出现在回收站、可还原 | 资源管理器可见、还原后文件内容不变 | 未执行 |
| W2 | 设置页切换「永久删除」后清理不再进回收站，重启应用回到回收站 | 关闭再开，设置页显示「移入回收站」 | 未执行 |
| W3 | `C:\`、`C:\Windows`、`C:\Windows\System32`、`C:\Program Files` 作为目标被拒绝 | 入口返回 blocked，无任何文件变动 | 未执行 |
| W4 | 含 `.env` 的缓存目录清理后 `.env` 仍在，日志显示跳过 1 个 | 文件存在 + 日志「跳过」 | 未执行 |
| W5 | 「同时清空回收站」勾选后弹确认、超时（300s）不卡界面、`_clean_done` 正常 | 界面恢复可点、日志有超时提示 | 未执行 |
| W6 | `--profile` 在真实 Windows 上打印展开后的绝对路径且无未解析变量 | 输出无 `%` | 未执行 |

### 12.6 本批未验证项清单

1. Windows 回收站行为（`SHFileOperationW` + `FOF_ALLOWUNDO`、批量删除、被占用文件的重试/失败回调）—— Linux 用替身函数验证调用路径，未验证系统行为。
2. GUI 渲染：设置页「删除方式」切换、概览提示刷新、保守模式红色横幅、各确认弹窗文案排版（沙箱用 tkinter 桩，仅保证不抛异常）。
3. 真实多行/超长路径与管理员权限下的删除、`C:\Windows\Temp` 等实际清理目标在 Windows 上的可删性。
4. PyInstaller 打包（`cleaner.spec` 未改动，`build.bat` 未执行）。
5. Windows 上 `validate_rules(strict_env=True)` 的实际通过情况（Linux 上相关变量不存在，只验证了「未知变量必报错」与 fail-closed 兜底）。
6. `test_folder_compare.py` 的「识别内容不同」依赖文件时间戳，属**已知不稳定用例**（实测 27/0、26/1、26/1），
   结论按「26~27 通过 / 0~1 失败」记录，不承诺稳定全绿。
7. 8.3 短名（`PROGRA~1`）与目录联接/junction 的归一化：代码走 `GetLongPathNameW`，但 Linux 无法验证实际效果。
8. **已知限制（R2，待办）**：卷 GUID 路径（`\\?\Volume{…}\…`）与 `\\?\GLOBALROOT\…` 目前既不会被硬拒绝、
   也不会归一化成盘符路径 —— 归一化后是 `volume{…}` / `globalroot` 形态，匹配不到系统目录键。
   本批不修，后续批次按「解析卷 GUID → 盘符」或「直接拒绝该前缀」处理，并补用例。


### 12.7 复检（batch1-recheck）整改记录

| 编号 | 问题 | 整改 |
|---|---|---|
| E1 | 路径未归一化即可绕过系统目录拒绝 | `_norm_key` 先剥 `\\?\` 前缀，再用 `ntpath.normcase(ntpath.normpath(...))`（Windows 形态）或 `os.path.normcase/normpath`（POSIX 形态）归一化，`..` / `.` / 混用斜杠 / 大小写全部收敛；8.3 短名在含 `~` 时用 `GetLongPathNameW` 解析 |
| E2 | `System32` / `ProgramData` 整子树禁删，6 个既有目标永久 0 删除 | 精确放行 `_SYSTEM_CLEANUP_ALLOW`（dx_shader、bitlog、RtBackup、wer_reports、defender_history/localcopy/quarantine），其余 System32 / ProgramData 子树仍拒绝。**影响面**：这 6 个清理目标恢复可删；`C:\ProgramData\Microsoft\Crypto`、`System32\config` 等敏感路径仍被拒绝（有测试覆盖） |
| E3 | `dist/C_Cleaner.exe` 是旧引擎产物被强加入库 | `git rm --cached dist/C_Cleaner.exe`（`.gitignore` 早已忽略 `dist/*.exe`），新增静态断言 `test_dist_is_not_tracked`：`git ls-files dist/` 必须为空 |
| E4 | 启动校验漏 `roots`/`scan_roots`、校验假键 `supports`、异常被吞 | 校验字段改为 `MACHINE_TARGET_FIELDS = ("paths", "roots", "scan_roots")`；生产在 Windows 上启用 `strict_env`；`cleaner` 捕获异常后保留 `_PROFILE_IMPORT_ERROR` 并经 `profile_diagnostic()` 输出到日志 / CLI / UI |
| E5 | 保守模式横幅在底部（`row=3`） | 改为 `next_row` 动态行序：0=横幅、1=页头、2=内容、3=底部；横幅同时展示校验诊断首行 |
| E6 | 文档红绿数字与实测不符、`expand_path` 注释过期 | 本节数字按实测重写；`cleaner.py` 中「%ROAMING% 别名」注释已改为当前变量规则 |

附带修复：`sanitize_path_prefixes` 的 `..` 检测改为先统一斜杠再拆段（原先在 Linux 上会放行 `..\windows\system32`），`test_all` 因此由 68/4 变为 69/3。


### 12.8 第三轮整改（batch1-recheck2）

| 编号 | 问题 | 整改 |
|---|---|---|
| E1 | 设备前缀与分量尾随空格/点仍可绕过系统目录拒绝 | `_strip_device_prefix` 统一剥 `\\?\`、`\\.\`、`//?/`、`//./`（含 `\\?\UNC\` → `\\server\share`）；`_strip_component_pads` 逐段去掉尾随空格与点（`. `/`..` 段原样保留）；归一化后再做 `normpath`/`normcase`。新增 7 类变体回归用例 |
| E4 | `strict_env` 只校验前缀与 allowlist，清理项漏检 | `strict_env` 追加遍历 `MACHINE_TARGETS` 的 `paths/roots/scan_roots`，未解析即报错并给出发起条目 id；新增用例 |
| E5 | 保守模式提示不区分「缺失」与「校验失败」 | 新增 `_PROFILE_LOAD_STATE`（ok/missing/invalid）与 `profile_note()`：校验失败时显示诊断首行（含条目编号），缺失时才显示「未找到 machine_profile.py」；完整诊断仍写日志 |

**说明（历史重建）**：第 1 批返工期间，沙箱环境曾把工作区整体快照成单个提交，导致我此前按 §8 建立的
`50cd259 → 7eeed1c → … → ee25b16` 提交链被覆盖丢失（当前历史为 `be7ec2b` 快照 + 其后追加的整改提交）。
后续提交只做增量追加，**不再重建历史**。

**8.3 短名 / 设备前缀的验证边界**：`GetLongPathNameW` 与 `\\.\` 设备命名空间的实际解析只能在 Windows 上确认；
Linux 侧只验证「字符串归一化后被判定为系统目录」这一可判定部分，列在 12.6 未验证项。


### 12.9 第四轮补充（batch1-recheck3）

| 编号 | 问题 | 整改 |
|---|---|---|
| R1 | 盘符相对路径 `C:Windows\System32\x.dll`、`\\.\C:Windows\...` 未被拒 | `_hard_block_reason` 增加 `^[a-z]:(?![\\/])` 判定,返回 `盘符相对路径`(计入受保护跳过);补 4 类变体用例,正常绝对路径与 POSIX 路径不受影响 |
| R2 | `\\?\Volume{…}`、`\\?\GLOBALROOT` 可绕过 | **已知限制,本批不修**,已记入 12.6 待办 |


---

## 13. 批次 2（P1）：GUI/CLI 一致性与数据丢失防护

> 依据 `fix-plan.md` 批次 2 / `fix-standard.md` §1.1、§2.3、§3。提交链按 §8 拆分：
> `refactor(engine)` → `feat(clean)` → `fix(sync)` → `test(fs)` → `docs`。

### 13.1 修改点

| 文件 | 改动 |
|---|---|
| `cleaner.py` | ① 新增 `CleanSession` + `prepare_clean_session()`：白名单只读一次、目标级筛选（非系统盘 command 项 / 保守模式 / 非管理员系统级高级项）、advanced 门禁、还原点硬约束，全部收在一处；② `Cleaner.__init__` 缺 `whitelist` 抛 `ValueError`，并新增 `policy` / `dry_run` 参数，`_delete_one` / `clean_wild_temp` 走 `delete_path(mode=..., dry_run=...)`；③ `delete_path` / `delete_paths` 增加 `dry_run` 透传；④ `CleanerTab._on_clean` 改为装配会话 + `_confirm_clean_session`（汇总确认）/`_confirm_advanced_targets`（逐项确认+还原点承诺）两个回调；⑤ `run_cli` 选项 1 默认只清非高级项；⑥ CLI 新增 `--policy` / `--dry-run` / `--allow-advanced`，`--json --dry-run` 输出 `would_delete`；⑦ `Card(tk.Frame)` 收进 `if TK_AVAILABLE:`，无 tkinter 时提供 `tk/messagebox` 占位（无 tkinter 可 `import cleaner` 并跑 `--scan --json`） |
| `file_sync.py` | `sync_one_way` / `sync_two_way` 开头校验源目录；`_scan_files` 返回 `(files, errors)`（`get_file_info` 失败、`os.walk` 报错都记录）；errors 非空禁止 `sync_delete`（one_way 跳过删除、two_way 跳过差异判定）；`compare_directories` 同步解包；删除仍只经 `cleaner.delete_path` |
| `fm_utils.py` | 无改动（`copy_file` 自批次 1 起已是「临时文件 + `os.replace`」原子实现，本次仅补用例） |
| `tests/engine_tests/` | 新增 `test_prepare_session.py`(25)、`test_sync_guard.py`(5)、`test_copy_atomic.py`(3)（目录原为 `tests/engine/`，§16.1 更名） |
| `tests/ui_tests/test_clean_session_flow.py` | 新增(3)：`CleanerTab._on_clean` 的会话装配（假 Tk / 假线程，不启 mainloop）（目录原为 `tests/ui/`，§16.1 更名） |
| `tests/static/test_engine_import.py` | 新增：屏蔽 tkinter 后 `import cleaner` 与 `--scan --json` 必须成功 |
| `tests/test_functional.py`、`tests/test_p0_fixes.py` | 旧脚本的 `Cleaner(...)` 构造补 `whitelist`（构造契约变更的必然结果） |
| `README.md` | 命令行章节补 `--policy` / `--allow-advanced` / `--dry-run` 与迁移说明 |

### 13.2 行为变更（用户可感知，含迁移方式）

| # | 变更 | 影响 | 迁移方式 |
|---|---|---|---|
| 1 | **CLI 拒绝 advanced**：`--clean --level advanced` 或 `--level all` 加 `--yes` 不再直接执行高级项，打印错误并以退出码 2 结束 | 定时任务/脚本里原本「一键清全部」的命令会失败 | 加 `--allow-advanced`；非管理员时系统级命令项仍会被剔除并打印清单 |
| 2 | `--yes` 不再隐含「允许高级项」 | 同 #1 | 同上 |
| 3 | CLI 非管理员只剔除 **command 类**高级项（原实现剔除全部 advanced） | 文件类高级项（如 `C:\$WINDOWS.~BT`）会尝试执行，受保护/无权限项逐个跳过并计入 skipped/errors | 无需迁移；要完全跳过高级项用 `--level safe|local|caution` |
| 4 | 交互式 `--cli` 选项 1 默认只清非高级项 | 不再一键清 106 项（原包含 `dism_resetbase` / `vss_shadow_cleanup` / `hibernation_disable`） | 需要高级项时在提示处回答 `y`（仍需管理员权限） |
| 5 | `Cleaner` 构造必须传 `whitelist` | 任何第三方脚本 `Cleaner(...)` 缺参会抛 `ValueError` | 用 `prepare_clean_session()` 或 `load_whitelist()` 取白名单后传入 |
| 6 | 同步删除在「源目录不存在 / 扫描有失败项」时一律跳过 | 以前可能把目标端文件误删；现在会保留并写日志 | 无需迁移，修复数据丢失风险 |
| 7 | 无 tkinter 环境可直接跑引擎与 `--scan/--clean` | 打包/CI 更稳 | 无需迁移 |

> 删除默认策略仍为 **回收站**（批次 1 结论），`--policy purge` 需显式传参；`--policy` 非法值退出码 2。

### 13.3 验收（Linux 沙箱实测）

```
python -m unittest discover -s tests -t .        # Ran 87 tests ... OK（批次 2 收口时实测，含 tests/ui 3 条）
python cleaner.py --clean --level advanced --yes # 退出码 2 + 「需显式加 --allow-advanced」
python cleaner.py --clean --level advanced --allow-advanced --dry-run
                                                 # 「已跳过 5 项(需要管理员权限)」并列出 dism/hibernation/vss/cleanmgr
python cleaner.py --scan --policy bogus          # 退出码 2
python -c "import cleaner; print(len(cleaner.CLEAN_TARGETS))"   # 106(无 tkinter 环境)
```

未验证项（只能在 Windows 10/11 验证）：
1. `--clean --ids user_temp --yes` 时白名单文件确实保留（回收站实际移动结果）；
2. GUI 勾选高级项后逐项强确认 → 还原点创建 → 清理全流程与弹窗顺序；
3. 管理员 + 高级项 + 关闭系统保护 → 还原点失败中止的界面提示；
4. `--policy purge` 在 Windows 上的永久删除与回读确认；
5. PyInstaller 打包产物（`cleaner.spec`）8 页冒烟与 `--scan/--clean`。

### 13.4 GUI / CLI 一致性对照表（批次 2 出口标准）

| 维度 | GUI 路径 | CLI 路径 | 是否同源 |
|---|---|---|---|
| 白名单 | `prepare_clean_session()` 读一次 → `session.whitelist` → `Cleaner(whitelist=...)` | 同一条装配链 | ✅ 同一个函数、同一个 dict |
| 高级项 | `confirm_advanced` 回调（`_confirm_advanced_targets`：汇总后逐项强确认 + 还原点承诺） | `--allow-advanced`（`--yes` 不隐含） | ✅ 同一个门禁分支，拒绝文案区分 GUI/CLI |
| 还原点 | 有高级项即 `create_restore_point()`；管理员失败 → 中止；非管理员告警后继续文件类高级项 | 完全同左（`_run_headless_inner` 不重复实现） | ✅ 同一段代码 |
| 删除策略 | 设置页 `get_delete_mode()` → `session.policy` | `--policy recycle|purge` → `session.policy` | ✅ 同一个 `_resolve_policy` |

其它出口项：
- 同步三条防护（源缺失 / 扫描不完整 / 停止请求）= `tests/engine/test_sync_guard.py` 5 条用例全绿；
- 无 tkinter：`python -c "import cleaner; print(len(cleaner.CLEAN_TARGETS))"` → 106，`python cleaner.py --scan --json` 可跑（`tests/static/test_engine_import.py` 门禁）；
- `copy_file` 原子替换未再改动：`atomic_copy` 的临时文件建在**目标同目录**（不会跨卷），`os.replace` 失败时清理临时文件并返回 False、旧目标原样保留。**不采用**计划里「回退为直接覆盖复制」的兜底——直接覆盖会截断旧文件，等于把批次 1 修掉的数据丢失问题重新引入；覆盖失败由同步流程记为错误（`_record_failure` 写 error 日志 + 失败清单，收尾如实汇报并返回 False，界面显示「同步已停止或失败」），见 §14.2。

## 14. 批次 2 复查整改与启动崩溃修复移植（2027-01-01）

> 依据 `qa/batch2-recheck.md` 的两处必改项，以及 GitHub master（HEAD `8037cef`，修复提交 `c1d4a7f`）里的 `_safe_print` 启动修复。
> 基准是团队副本现有代码，**未用 master 覆盖任何文件**；master 只作为参考，改动逐处适配。

### 14.1 移植：windowed exe 启动崩溃（`_safe_print`）

**问题**：`console=False` 打包后 `sys.stdout` 是 `None` 或已被关闭的流。`main()` 在 GUI 创建之前打的那几行提示如果走裸 `print`，会抛 `AttributeError` / `ValueError`，进程在建出窗口前就结束 —— 用户看到的是「双击无反应」。

| 位置 | 改动 |
|---|---|
| `cleaner.py` `_stdout_usable()` | 新增：`sys.stdout` 为 `None` 或 `write("")` 抛异常时判为不可用 |
| `cleaner.py` `_safe_print()` | 新增：stdout 可用才 `print`；不可用则降级写 `_logger.info`，`print` 本身失败（如 gbk 控制台编码 ✓/ℹ）也只记 warning，**永不抛** |
| `cleaner.py` `main()` | 5 处启动提示改走 `_safe_print`：保守模式块（GUI 之前最早的一段）、非管理员块、新版 UI 回退提示、GUI 回退 CLI 提示、无 stdin 提示。`run_cli` / `run_headless` 的 stdout 输出保持 `print`（那是真正的控制台场景，改了会污染 `--scan --json`） |

master 的其余改动**未取**，理由如下：

| master 改动 | 是否取 | 理由 |
|---|---|---|
| `cleaner.spec` `runtime_tmpdir='_fm_runtime'` + `dist/启动.bat` 预建目录 | **不取** | 同一提交里的另一个独立故障（"Could not create temporary directory!"）。它依赖新的 exe 启动器先把工作目录切到 exe 所在目录并预建 `_fm_runtime`；团队副本的 `运行.bat` 是**源码运行器**，没有 exe 启动器，单独照搬会让 bootloader 在不可写的当前目录下解析相对路径，反而新增启动失败。属「与本次 print 修复无关且不完整」，故不动 |
| `cleaner.spec` `*collect_submodules('engine')` | 不取 | master 已拆出 `engine/` 包；团队副本仍是单文件引擎，没有该目录 |
| 三个 bat 全 ASCII 化 | 不取 | 是 cmd 代码页编码问题，与启动稳定性无关 |
| master 对 `cleaner.py` 的整体重写（-3673 行） | 不取 | 团队副本保留单文件引擎，无法整文件替换（任务也明确要求不覆盖） |

`_safe_input()` 仍只兜 `RuntimeError / EOFError / KeyboardInterrupt`，未额外捕获「stdout 已关闭时 `input(prompt)` 抛 ValueError」—— 与 master 行为一致，且 windowed exe 下 `sys.stdin` 是 `None`，`_has_stdin()` 会先返回 False，走不到该分支；登记为已知边界，不扩大本次改动范围。

**回归测试**：`tests/test_startup_safe_print.py`（8 条，不依赖真实 GUI）
1. 静态门禁：AST 检查 `main()` 里不存在裸 `print(` 调用；
2. 单元层：`_stdout_usable()` 对 `None` / 已关闭流返回 False，`_safe_print()` 不抛且降级写日志，stdout 可用时输出不变；
3. 端到端：子进程把 `sys.stdout` 换成已关闭的流后跑 `main()`（非管理员分支 / 保守模式分支各一条），要求退出码 0。

**先红后绿**：同一份测试对 `ec82cff`（修前）→ `FAILED (failures=4, errors=4)`，其中端到端用例报在 `cleaner.py:7380 print("=" * 60)` 的 `ValueError: I/O operation on closed file`；对修后代码 → `OK`。

### 14.2 整改：同步复制/更新失败不再静默

`batch2-recheck.md` 第 4 节复现的问题：`copy_file` 失败时同步循环没有 `else` 分支，`sync_one_way` 仍返回 `True` 并打印「同步完成。执行操作数: 0」，目标文件其实不存在。

| 位置 | 改动 |
|---|---|
| `file_sync.py` `_record_failure()` | 记录失败项（路径/操作/原因）并写 `error` 日志 |
| `file_sync.py` `_finish_report()` | 收尾统一汇报：有失败项时打印「同步完成。但有 N 项失败(成功 M 项)：…」并**返回 False**，让界面显示「同步已停止或失败」而不是「同步完成」 |
| `file_sync.py` `sync_one_way` | 复制 / 更新的 `if copy_file(...)` 各补 `else` 记账；收尾改走 `_finish_report(operations, "同步完成。")`；开头重置 `_failures` |
| `file_sync.py` `sync_two_way` | A→B / B→A 的复制、更新共 4 处补 `else` 记账；收尾同样走 `_finish_report`；开头重置 `_failures` |

删除失败不另设 else：`_delete_path` 失败已由 `ui/pages/folder_sync.py:1066` 记 warning 并提示，不属于静默路径。UI 侧无需改动（`_on_done(ok=False)` 已经提示「同步已停止或失败」）。

**回归测试**：`tests/engine/test_sync_failure_report.py`（5 条）——复制失败 / 覆盖失败（旧文件保留）/ 双向两侧失败 / 全成功行为不变 / 失败清单不串轮。先红后绿：对修前代码 `FAILED (failures=4, errors=1)`，修后 `OK`。

### 14.3 文档更正

| 位置 | 更正 |
|---|---|
| §13.1 | 补 `tests/ui/test_clean_session_flow.py`(3) —— 之前漏记，导致用例数少 3 |
| §13.3 | `Ran 84 tests` → `Ran 87 tests`（含 `tests/ui` 3 条），按实测更新 |
| §13.4 末条 | 「覆盖失败交由同步流程记为错误并在界面提示」由**声明**改为**事实**：写明经 `_record_failure` + `_finish_report` 落地，返回 False、界面显示失败，并指向 §14.2 |
| 本节 | 新增启动修复与同步整改记录 |

### 14.4 验收（Linux 沙箱实测）

```
python -m unittest discover -s tests -t .   # Ran 100 tests ... OK
                                            #   87(批次 2 收口) + 8(启动 safe_print) + 5(同步失败汇报)
git ls-files dist/                          # 0 行(构建产物不入库)
git check-ignore -v dist/foo.exe            # .gitignore:21:dist/*.exe
```

### 14.5 未验证项（只能在 Windows 10/11 验证）

1. `console=False` 打包产物双击启动：非管理员 / 保守模式两条提示不再中断进程（沙箱只能用「已关闭 stdout + 子进程」等价复现，不能替代真实 windowed exe）；
2. PyInstaller 产物同步覆盖被占用目标文件时，`_failures` 文案与进度条收尾在界面上的实际观感（逻辑层已用打桩 `copy_file` 覆盖）；
3. master 未取的 `runtime_tmpdir` 一项：团队副本当前 spec 仍为 `None`，若在安全软件重定向 `%TEMP%` 的机器上出现 "Could not create temporary directory!"，需另行评估（本轮未改）。

## 15. 批次 4：engine 拆分（架构改造，2027-01-01）

目标：把 7488 行的单文件 `cleaner.py` 按职责拆成 `engine/`（引擎层）+ `ui/`（界面层），
`cleaner.py` 收敛为兼容壳；**本批不做任何行为变更**。

### 15.1 新增引擎模块（`engine/`）

| 文件 | 行数 | 职责 |
|---|---|---|
| `engine/targets.py` | 1835 | 本机档案加载与保守模式、常量与日志、`CleanTarget`/`Level`/`Kind`、清理项规格、白名单读写、`DeletePolicy`/`DeleteResult`/`DeleteContext`、`_norm_key` 与 `delete_block_reason` |
| `engine/winapi.py` | 284 | `is_admin`、DPI、`list_drives`、`get_disk_usage`、还原点、回收站 `move_to_recycle_bin(_batch)` / `empty_recycle_bin` |
| `engine/fs_ops.py` | 885 | 路径展开、`human_size`、原子复制、安全删除、目录统计、scandir 遍历、**唯一删除入口** `delete_one`/`delete_many`/`delete_path(s)` |
| `engine/scanner.py` | 481 | 四类扫描策略 + `Scanner` |
| `engine/session.py` | 202 | `CleanSession` / `prepare_clean_session` |
| `engine/cleaner.py` | 291 | `Cleaner` 执行器 |
| `engine/analyzer.py` | 401 | `Analyzer`（大文件 / 文件夹 / 重复） |
| `engine/cli.py` | 516 | `run_cli` / `run_headless` / `_safe_print` / usage |
| `engine/__init__.py` | 141 个符号 | 引擎层导出面 |

### 15.2 新增/改造界面模块（`ui/`）

| 文件 | 改动 |
|---|---|
| `ui/theme/palette.py` | 新增：`WC` / `_LightTheme` / `_DarkTheme` / `ThemeManager` / `apply_theme`（纯数据，不 import tkinter） |
| `ui/components/legacy.py` | 新增：旧 Tk 组件（`Card` / `wechat_button` / 强确认弹窗 / 回收站体积）+ 无 tkinter 时的 `tk` 垫片与 `TK_AVAILABLE` |
| `ui/pages/junk_files.py` | 由「转发 `core.CleanerTab` 的薄封装」改为 `CleanerTab` **实装** + `JunkFilesPage` 包装 |
| `ui/pages/large_files.py` | 同上（`BigFilesTab` / `LargeFilesPage`） |
| `ui/pages/folder_size.py` | 同上（`FolderSizeTab` / `FolderSizePage`） |
| `ui/pages/duplicate_files.py` | 同上（`DuplicateTab` / `DuplicateFilesPage`） |
| `ui/legacy_app.py` | 新增：旧版 `MainWindow`（新版 UI 启动失败时的回退） |

### 15.3 入口与构建

| 文件 | 改动 |
|---|---|
| `cleaner.py` | 7488 → 259 行：只保留 `main()`、`if __name__`、engine 全量再导出、UI 名字的模块级 `__getattr__`；**不含任何 Tk 类** |
| `cleaner.spec` | `hiddenimports` 增加 `*collect_submodules('engine')` |
| `build.bat` | 临时构建目录同步复制 `engine/`；补上此前漏拷的 `dir_compare.py`（`ui/pages/folder_sync.py` 依赖它） |

### 15.4 唯一的行为等价改写（仅 1 处）

`run_headless()` 在无头报告落盘后会弹一个提示框，原实现直接在引擎里 `import tkinter`。
引擎层不允许 import tkinter，故改为调用可选钩子 `_report_notifier`（默认 `None`），
由 `cleaner.py` 兼容壳在 tkinter 可用时接到原弹窗实现 —— 经 `python cleaner.py` 启动时行为与拆分前一致。

搬迁时对 UI 模块做过两类**机械改名**，都用 token 级改写（不碰字符串字面量与注释）：

1. `WC` / `CURRENT_THEME` / 主题类 → `palette.<name>`（`CURRENT_THEME` 在 `apply_theme()` 里会被重新绑定，
   模块级别名会拿到旧值）；
2. 少数跨模块调用 → `rules.*` / `winapi.*`（模块属性调用，便于按模块打桩）。

ttk 样式名（`"WC.Treeview"` 等 16 处字符串）**保持原样**：`make_styled_styles` 配置的名字
与 `overview / find_same / folder_sync / components.progress` 请求的名字必须一致，改名会让
那 4 个未迁移页面静默回落到 ttk 默认外观。

### 15.5 测试调整（只改指向，不放宽断言）

| 位置 | 调整 |
|---|---|
| `tests/test_p0_fixes.py` | 档案状态/删除策略/回收站替身/回收站等待超时的打桩改到 `engine.targets` / `engine.winapi` / `ui.pages.junk_files`；`_DELETE_MODE` 状态注入同步搬家 |
| `tests/engine_tests/test_prepare_session.py` | `load_whitelist`/`profile_conservative`/`is_admin`/`create_restore_point`/`_safe_input`/`Scanner`/`Cleaner` 打桩改到 `engine.targets`/`engine.winapi`/`engine.cli` |
| `tests/ui_tests/test_clean_session_flow.py` | `messagebox`/`threading`/`get_delete_mode`/`Cleaner` 打桩改到 `ui.pages.junk_files` |
| `tests/static/test_single_delete_entry.py` | 扫描范围补 `engine/`，白名单键跟随文件搬移（否则该门禁会因「扫不到删除调用」而静默失效） |
| `tests/{test_machine_profile,test_functional,test_all,research_smoke}.py` | 修正 `sys.path` 顺序：把仓库根放在 `tests/` 之前（当时 `tests/ui` 会遮蔽仓库根的 `ui` 包，§16.1 已改名根除） |
| `tests/test_all.py`（手工主套件） | 静态断言的源码来源改为归属文件（`ui/legacy_app.py` / `ui/pages/*` / `engine/*` 聚合）；`subprocess` / `_APP_DIR` / `input` / `sys` 的打桩改到 `engine.winapi` / `engine.targets` / `engine.cli`（原 `cleaner._APP_DIR` 打桩会写真实 `%APPDATA%`） |

所有断言文本未改动。

### 15.6 验收（Linux 沙箱实测）

```
python -m unittest discover -s tests -t .   # Ran 100 tests ... OK（每批都跑）
python tests/test_all.py                    # 68 passed, 4 failed（与拆分前基线逐项相同）
grep -rn "tkinter" engine/                  # 仅 docstring 提到,无 import
python -c "import sys; sys.modules['tkinter']=None; import cleaner"   # OK
python cleaner.py --scan --json --ids user_temp > new.json
diff base.json new.json                     # 与拆分前输出逐字一致(另测 --profile / --clean --dry-run --json)
```

`tests/test_all.py` 的 4 项失败是 Linux 沙箱环境限制（`ctypes.windll` 缺失 ×2、`get_disk_usage`、
无 tkinter），拆分前基线同样失败这 4 项；21 项因拆分产生的回归已全部修回：
静态断言的源码来源改为「归属文件」（`ui/legacy_app.py` / `ui/pages/*` / `engine/*`），
打桩目标改为 `engine.winapi` / `engine.targets` / `engine.cli`。

拆分前后「非空代码行」逐行比对：仅原模块 docstring 与
`if TK_AVAILABLE and "--cli" not in sys.argv:` 一行被等价改写，无代码丢失。

### 15.7 兼容壳的已知边界

`cleaner.py` 不再暴露 stdlib 名字（`subprocess` / `sys` / `ctypes` / `Path` 等）。
旧代码若用 `mock.patch("cleaner.subprocess.run")` 这类按模块属性打桩的写法，现在会得到
明确的 `AttributeError`（而不是「补丁打空、测试假绿」）；请把打桩目标改到引擎归属模块。

---

## 16. 批次 4 复核整改（M1 + 建议级，2027-01-01）

> 依据 `qa/batch4-recheck.md`。提交链按 fix / test / docs 拆分。

### 16.1 M1（必须修）：测试包名遮蔽产品包

复查结论：`tests/engine/` 与产品包 `engine/` 同名，且 `tests/ui/` 与产品包 `ui/` 同名。
`python -m unittest discover -s tests`（不带 `-t .`）会用 `tests/` 当 top_level_dir 并插到
`sys.path` 最前，测试包于是遮蔽产品包。

| 调用方式 | 改前（`60ee489`） | 改后 |
|---|---|---|
| `python -m unittest discover -s tests -t .` | 102 tests OK | **105 tests OK** |
| `python -m unittest discover -s tests` | 29 tests，**3 failures + 15 errors** | **105 tests OK** |
| `python -c "import sys; sys.path[:0]=['tests','.']; import cleaner"` | `ModuleNotFoundError: No module named 'engine.targets'` | OK |

改动：

1. `tests/engine` → `tests/engine_tests`，`tests/ui` → `tests/ui_tests`（`git mv`，只改目录名，用例内容不动）；
2. 两个 `__init__.py` 写明改名原因与两种受支持的调用方式；
3. 三处已失效的 `sys.path` 注释（原理由「避免 tests/ui 遮蔽 ui 包」）改为「直接运行本文件时也要能导入产品包」；
4. 新增门禁 `tests/static/test_engine_import.py::TestPackageNameGate`：`tests/` 下的包名不得与产品顶层
   模块/包同名，否则重新引入同名目录会立刻红。

### 16.2 静态门禁补根级脚本（原 `bench_dup.py` 漏检）

- `PRODUCTION_FILES` 补 `bench_dup.py`；新增 `NON_PRODUCTION_FILES`（当前为空）用于显式豁免非生产脚本。
- 新增 `test_root_scripts_are_all_scanned`：根级 `*.py` 必须全部登记，漏登记即失败（避免门禁再次静默漏检）。
- 变异验证：往 `bench_dup.py` 注入 `os.remove("x")` → 门禁 `FAILED bench_dup.py:159 _sneaky_cleanup.remove`；
  往根级新增未登记脚本 → `test_root_scripts_are_all_scanned` FAILED。

### 16.3 `dist` 边界断言不再「无 `.git` 就跳过」

`git archive` 导出、源码 zip 分发、无 `.git` 的 CI 里，原实现会 `skipTest`，等于该断言不存在。
现在：有 `git` 且能查索引 → 仍用 `git ls-files dist/`；否则退化为文件级判定 ——
`.gitignore` 必须显式声明 `dist/` 边界，且 `dist/` 内不得出现 `*.py` / `*.pyc`。
导出树（无 `.git`）实测执行并通过，不再是 skipped。

### 16.4 主题重着色补「白字豁免」正分支用例

`tests/ui_tests/test_recolor_no_tk.py` 新增 `test_button_white_text_is_preserved`：
桩控件继承垫片的 `recolor.tk.Button`，让 `isinstance(widget, tk.Button)` 为真（此前恒为 False，
`preserve_button_text=True` 从未被执行），断言：

- 按钮 `fg` / `activeforeground` 的白色**不被映射**；
- 按钮 `bg` 仍照常重着色（豁免范围不得过宽）；
- 同样的白字出现在非按钮控件上时**照常映射**。

变异验证：把 `preserve_button_text` 置为恒定 False → 该用例 FAILED；
让按钮整棵子树跳过重着色 → `BTN_BG` 断言 FAILED。

### 16.5 静态断言按归属文件取源码 + 默认启动路径守卫

- 删除把 10 个文件拼成大字符串的 `_read_cleaner_src()`，改为 `_read_src(relpath)` 逐文件读取，
  每个断言只读其归属文件：`main()` → `cleaner.py`、`_fix_tcl_tk_paths_for_pyinstaller` → `engine/cli.py`、
  `is_admin`/`set_dpi_awareness` → `engine/winapi.py`、`disk_bar` → `ui/pages/junk_files.py`、
  `task_progress` → `ui/legacy_app.py`、`make_styled_styles` → `ui/components/legacy.py`。
- 顺带修掉一条**静默空转**的断言：`_apply_theme` 已改名为 `_on_theme_change`，原用例用
  `if apply_theme_match is not None:` 包裹，改名后一直跳过；现在直接断言 `_on_theme_change`
  内必须调用 `self.log_text.configure`。
- 跨文件比「定义先后顺序」的断言（`disk_bar_idx < task_progress_idx`）改为各自的归属断言。
- 给默认启动路径 `ui/app.py` 补两条与 `legacy_app` 等价的守卫：
  `test_new_app_build_methods_called_in_init`（类内 `_build_shell` / `_bind_keys` 都必须在 `__init__` 调用）
  与 `test_new_app_pages_cover_nav_items`（8 个导航项都要有 `_ensure_page` 分支与 `PAGE_META` 文案，
  否则新增导航项会静默落到设置页）。

### 16.6 验收（Linux 沙箱实测，CPython 3.13.5）

```
python -m unittest discover -s tests -t .   # Ran 105 tests ... OK
python -m unittest discover -s tests        # Ran 105 tests ... OK（改前 29 tests / 3F+15E）
python tests/test_all.py                    # 70 passed, 4 failed（改前 68/4；4 项失败与基线同为环境限制）
```

105 = 102（复核基线）+ 1（包名门禁）+ 1（根级脚本覆盖）+ 1（recolor 白字正分支）；
`tests/test_all.py` 70 = 68 + 2（新骨架守卫）。

### 16.7 未验证项（需 Windows 实机）

- 改名与门禁都与平台无关，Linux 结论可直接沿用；
- 但「双主题切换下主/危险按钮白字仍为白色」只在桩上验证了判定逻辑，真实 `tk.Button` 渲染仍需 Windows 实机确认
  （沿用 §8-B 清单第 5、6 项）。

## 17. Windows 实机验证问题修复（2027-01-01，`a5a33f7` 之后）

> 实机跑 `tests/test_all.py` 与 `build.bat` 暴露的 3 个问题。只改测试与构建脚本，不动产品引擎。

### 17.1 `main() DPI 优先于 admin` 用例卡死（拉起真 GUI）

- 原因：用例 mock 的是 `_cleaner_mod.TK_AVAILABLE`，而 `main()` 已改用 `_tk_present()` 判定；
  mock 失效后在 Windows 桌面环境会真的 `MainWindow().run()` 进 mainloop，测试进程不退出。
- 修复：改 mock `_cleaner_mod._tk_present` 返回 `False`，`main()` 走 CLI 分支（`run_cli` 已被 mock）。
- 结论：`tests/test_all.py` 可完整跑完，不再挂起、不弹窗。

### 17.2 「并发删 1000 文件」断言过时（默认已是回收站）

- 原因：默认策略是回收站，文件移入回收站时字节计入 `recycled`、`freed=0`；
  原断言 `freed == 1024000` 恒失败。且 `_remove_files_concurrent` 只回传 `(removed, freed)`，测试看不到 `recycled`。
- 修复：用例改走统一入口 `delete_paths(...)` 取完整统计，断言
  `removed == 1000 and freed + recycled == 1024000`，同时接受回收站与永久删除语义，并在 PASS 行打印实际模式。
- `safe_remove_dir(parallel=True)` 那条用例语义就是永久删除（`mode=DELETE_MODE_PERMANENT`），断言不变。

### 17.3 `build.bat` 收尾报 `The directory is not empty.`（残留 `C:\fm_build_tmp\dist`）

- 原因：刚生成的 exe 常被杀软扫描/延迟释放句柄占用，`rmdir /s /q` 直接失败；且失败会让构建看起来出错、下次构建带着旧 `dist` 起跑。
- 修复：开头与收尾都改成「先 `del /f /s /q` 去只读文件 → 再 `rmdir /s /q` → 等 2 秒重试一次」，
  输出全部重定向；仍失败只打印提示（可稍后手动删），脚本统一 `exit /b 0`。开头清理会把残留 `dist` 里的旧 exe 一并删掉，不会把上次产物当成本次产物。
- 附带坑：`build.bat` 里的中文 `echo` 在 **LF 行尾 + UTF-8** 下会被 cmd 按字节切坏
  （出现 `'清掉' is not recognized` 之类报错，xcopy/清理行被吞）。本仓库 `core.autocrlf=true`，
  `build.bat` 必须保持 **CRLF**；用编辑器改写后请确认行尾未被改成 LF。

### 17.4 验收（Windows 11 实机）

```
python -m unittest discover -s tests -t .   # Ran 105 tests ... OK
python tests/test_all.py                    # 74 passed, 0 failed
build.bat                                    # exit 0, C:\fm_build_tmp 已删除, dist\文件管理大师V1.0.exe 重新生成
```

