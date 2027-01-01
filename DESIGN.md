# DESIGN — 文件管理大师 V1.0 UI 设计系统

> 风格：Clean Professional Light Desktop UI
> 框架约束：Tkinter + ttk（保留现有框架，不引入 CustomTkinter / PyQt / ttkbootstrap）

## 1. 设计令牌

### 1.1 颜色

| 语义 | 令牌 | 值 | 用途 |
|---|---|---|---|
| 应用背景 | `BG` | `#F5F7FA` | 窗口底色、内容区 |
| 表面 | `CARD` | `#FFFFFF` | 卡片、侧边栏、表格背景 |
| 表面次级 | `CARD_ALT` | `#FAFBFC` | 斑马纹、次级面板 |
| 主色 | `GREEN`（历史命名，语义 = Primary） | `#2563EB` | 主按钮、选中态、进度条 |
| 主色悬停 | `GREEN_DARK` | `#1D4ED8` | 按钮按下/悬停 |
| 主色浅底 | `GREEN_LIGHT` | `#EFF4FF` | 选中行、悬停底 |
| 主文字 | `TEXT` | `#1F2937` | 标题、正文 |
| 次文字 | `TEXT2` | `#667085` | 说明、标签 |
| 弱文字 | `TEXT3` | `#98A2B3` | 辅助、占位 |
| 边框 | `BORDER` | `#E5E7EB` | 分割线、输入框 |
| 边框浅 | `BORDER_LIGHT` | `#EEF1F5` | 卡片描边 |
| 成功 | `SUCCESS` | `#16A34A` | 完成提示 |
| 警告 | `ORANGE` | `#D97706` | 谨慎项、告警 |
| 危险 | `RED` | `#DC2626` | 高级项、删除 |
| 危险悬停 | `RED_DARK` | `#B91C1C` | 危险按钮按下 |
| 表头 | `TREE_HEAD` | `#F9FAFB` | Treeview Heading |
| 选中行 | `SEL_BG` | `#EFF4FF` | Treeview 选中 |

> 说明：`GREEN` 是历史命名，代码中被 200+ 处引用为主色。为避免大规模重命名风险，保留名称、改值为专业蓝，语义即 Primary。

暗色主题保留，色值同步调整为蓝主色体系（`#111827` / `#1F2937` / `#3B82F6`）。

### 1.2 字体

| 层级 | 字体 | 字号 | 字重 |
|---|---|---|---|
| 应用标题 | Segoe UI / Microsoft YaHei UI | 18 | bold |
| 页面标题 | 同上 | 15 | bold |
| 分区标题 | 同上 | 11 | bold |
| 正文 | 同上 | 10 | normal |
| 辅助 | 同上 | 9 | normal |
| 数值强调 | 同上 | 22 | bold |
| 等宽（日志/路径） | Consolas | 9 | normal |

Windows 10/11 中文环境回退顺序：`Segoe UI` → `Microsoft YaHei UI`。代码中统一用 `Microsoft YaHei UI`，其西文字形即 Segoe UI 家族。

### 1.3 间距（8px 栅格）

| 令牌 | 值 | 用途 |
|---|---|---|
| `XS` | 4 | 图标与文字 |
| `SM` | 8 | 控件内边距 |
| `MD` | 12 | 卡片内边距 |
| `LG` | 16 | 卡片间距 |
| `XL` | 24 | 页面边距 |

### 1.4 组件规格

| 组件 | 规格 |
|---|---|
| 侧边栏 | 宽 208px，白底，右侧 1px `BORDER`，导航项高 40px，选中左侧 3px 主色条 + `GREEN_LIGHT` 底 |
| 页头 | 高 64px，左标题 + 副标题，右侧主操作按钮 |
| 卡片 | 白底，1px `BORDER_LIGHT` 描边（Tkinter 无圆角，用 1px 外框模拟），内边距 12–16 |
| 主按钮 | 主色底 + 白字，高 32，水平内边距 16 |
| 次按钮 | 白底 + `BORDER` 描边 + `TEXT` 字 |
| 幽灵按钮 | 透明底 + `TEXT2` 字 |
| 危险按钮 | `RED` 底 + 白字 |
| 表格 | 行高 28，表头 `TREE_HEAD`，斑马纹 `CARD_ALT`，选中 `SEL_BG` |
| 进度条 | 高 6，槽 `BORDER_LIGHT`，条主色 |
| 输入框 | 白底，1px `BORDER`，内边距 6 |
| 状态栏 | 高 28，`TEXT2` 9px，左状态右进度百分比 |

## 2. 布局结构

```
┌──────────────┬─────────────────────────────────────────────┐
│ 侧边栏 208px │ 页头 64px（标题 / 副标题 / 主操作）           │
│              ├─────────────────────────────────────────────┤
│ 磁盘清理     │                                             │
│ v4.0.0       │  页面内容区（bg #F5F7FA，边距 24）            │
│              │                                             │
│ ▸ 概览       │                                             │
│ ▸ 垃圾清理   │                                             │
│ ▸ 大文件     │                                             │
│ ▸ 文件夹大小 │                                             │
│ ▸ 重复文件   │                                             │
│ ▸ 设置       │                                             │
│              ├─────────────────────────────────────────────┤
│ 管理员/主题  │ 日志抽屉（默认收起，展开 6 行）               │
│              ├─────────────────────────────────────────────┤
│              │ 状态栏（状态文字 / 进度百分比）               │
└──────────────┴─────────────────────────────────────────────┘
```

导航只保留现有功能对应的页面，不新增「清理历史」等未实现功能。

## 3. 页面规格

| 页面 | 内容 |
|---|---|
| 概览 | 系统盘使用率卡（已用/可用/总量 + 进度条）、全部磁盘列表、可清理体积入口、主扫描按钮 |
| 垃圾清理 | 复用 `CleanerTab`（目标磁盘选择 + 磁盘卡 + 四档清理项 + 扫描/清理） |
| 大文件 | 复用 `BigFilesTab`（目录筛选 + 结果表） |
| 文件夹大小 | 复用 `FolderSizeTab` |
| 重复文件 | 复用 `DuplicateTab` |
| 设置 | 主题切换、管理员状态、保护规则统计、配置目录、版本信息、关于本软件（邮箱 / GitHub） |

### 3.1 目标磁盘选择器（垃圾清理页）

- 位置：垃圾清理页顶部磁盘卡内第一行，标签「目标磁盘」+ 下拉框（`tk.OptionMenu`，`wechat_optionmenu` 样式）。
- 默认值：系统盘（`SystemDrive` 环境变量，通常为 C）。
- 选项来源：`cleaner.list_drives()` —— 用 `GetDriveTypeW` 枚举，排除光驱、不存在的盘符、已断开的网络映射盘。
- 副标题：灰色小字「系统级操作(组件存储/休眠/卷影)仅对系统盘生效」。
- 交互：切换后清空上次扫描结果（避免拿旧结果误判新盘路径），刷新磁盘容量与使用率。
- **联动实现**：`tk.OptionMenu` 不触发 `<<OptionMenuVarChanged>>` 虚拟事件，必须用 `StringVar.trace_add("write", ...)` 监听，否则切换后容量信息不会更新。

### 3.2 权限呈现（无 UAC 版）

- exe 不再强制提权（`uac_admin=False`），启动无 UAC 弹窗。
- 侧边栏底部：管理员 → 「管理员」（绿）；普通 → 「普通权限」（橙）。
- 设置页「运行状态」：显示当前权限；普通权限时追加一段说明，告诉用户哪些项需要「以管理员身份运行」。
- 清理确认流程：非管理员勾选系统级操作时，**在第一道确认前**剔除并弹窗列名，不让用户确认完才失败。

### 3.3 清理项分组操作（垃圾清理页）

- 四个分组（安全 / 本机优化 / 谨慎 / 高级）的标题行右侧各带**独立的「全选 / 反选」**按钮。
- 语义严格限定在本组档位内 —— 点击谨慎组的「全选」不会勾上高级项，反之亦然。
- 按钮样式：`ghost`（无边框、文字按钮），字号 8，padx=8 / pady=2，避免与分组标题抢占空间。
- 高级组折叠时按钮仍常驻标题行，展开/收起不改变按钮位置。
- 勾选状态变化经 `IntVar` write trace 实时驱动「可清理空间」统计，不等扫描结束。

### 3.4 目录比较（文件夹同步页）

采用 Beyond Compare 经典左右双栏结构，五区布局。

#### 区域 A · 顶部工具栏

| 行 | 控件 |
|---|---|
| 主行 | 开始比较 / 重新扫描 / 展开全部 / 折叠全部 / 显示全部文件 · 仅显示差异（互斥 Radiobutton）/ 文件同步 |
| 次行 | 差异类型、对象、名称、排序、判定依据（按内容 MD5） |

- 主操作「开始比较」用 primary，其余 secondary / ghost。
- 显示模式用 Radiobutton 而非 Checkbutton —— 「显示全部」与「仅差异」互斥。
- 过滤控件集中在次行，不与主操作抢视觉焦点。

#### 区域 B · 左右路径栏

- 左右对称：标签（宽 10，右对齐）+ 路径输入框 + 「浏览...」。
- 中间「⇄ 交换」按钮一键对调两侧，交换后自动重新比较。
- 输入框可键入路径，回车不触发比较（避免误触）。

#### 区域 C · 核心比较区

- `ttk.Treeview`，`show="tree headings"`：树列显示目录层级，`#0` 列固定宽 200。
- 数据列：`left`（左侧 A）、`status`（状态）、`right`（右侧 B）、`size_a`、`size_b`。
- 同一相对路径的左右条目**同行对齐**，符合 Beyond Compare 的阅读习惯。
- 状态配色（`tag_configure`）：

| 状态 | 颜色 |
|---|---|
| 相同 | `WC.TEXT3` 灰 |
| 内容不同 | `WC.ORANGE` 橙 + 加粗 |
| 仅左侧 | `WC.BLUE` 蓝 |
| 仅右侧 | `WC.SUCCESS` 绿 |
| 错误 | `WC.RED` 红 |

- 目录节点状态列显示子树差异数，如「内容不同 (3)」。

#### 区域 D · 底部统计栏

- 六项计数：总文件数 / 相同 / 仅左侧 / 仅右侧 / 内容不同 / 错误。
- 数字用 10 号粗体，说明文字用 `FONT_SMALL` + `WC.TEXT3`。

#### 区域 E · 右键菜单

| 分组 | 菜单项 |
|---|---|
| — | 打开文件、打开所在目录、查看文件属性 |
| — | 比较文件内容 |
| — | 复制到左侧、复制到右侧 |
| — | 删除文件、忽略此文件 |
| — | 重新比较 |

- 菜单项按当前选中项的可用性动态启用 / 禁用（`entryconfigure`）：单侧存在的项禁用「比较文件内容」与对应的复制方向。

#### 设计约束

- **比较与执行分离**：比较入口不携带任何写操作语义。
- **默认按内容判定**：MD5 是默认判定依据，「按内容(MD5,准)」只作为大目录下的性能开关。
- **复制 / 删除 / 忽略 / 同步后一律自动重新比较**，让状态变化可见。
- 目录复制走递归合并，不整目录覆盖。
- 删除默认只进回收站；永久删除只有本次运行在设置页显式切换后才生效（重启回到回收站，文案同步改成「永久删除」）。

## 4. 交互规范

- 所有长任务在 worker 线程执行，UI 更新经 `root.after()` 回主线程（沿用现有实现）。
- 删除前必须显式勾选 + 确认弹窗；高级项保留强确认输入。
- 扫描中禁用扫描按钮、启用取消按钮。
- 空状态：表格无数据时显示一行灰色提示，不伪造数据。
- 状态栏文案与顶部进度保持一致，百分比右对齐。
- 切换目标磁盘时清空扫描结果；清理确认弹窗必须写明目标磁盘。

## 5. 禁止项

- 不引入渐变背景、霓虹色、过度阴影、卡通圆角。
- 不用 emoji 作为导航/主操作图标。
- 不展示任何模拟或伪造的磁盘统计。
- 不改变删除语义（回收站优先、保护名单、强确认）。
- 不在非系统盘上执行系统级命令（组件存储 / 休眠 / 卷影 / cleanmgr）。
- 不让「只比较」入口带任何写操作副作用。
- 不让分组级全选跨档位生效。
- 不用「大小 + 时间戳」作为默认判定依据（会漏判同秒同大小文件）。
- 不做默认永久删除（右键删除默认进回收站，永久删除需在设置里显式开启，且不跨会话记忆）。

## 6. 模块边界与依赖方向（批次 4 / engine 拆分）

### 6.1 分层

| 层 | 文件 | 职责 | 允许依赖 |
|---|---|---|---|
| 定义与规则 | `engine/targets.py` | 本机档案 `machine_profile` 加载与保守模式、常量与日志、`CleanTarget`/`Level`/`Kind`、`_CLEAN_TARGET_SPECS`→`CLEAN_TARGETS`、白名单读写、删除策略 `DeletePolicy`/`DeleteResult`/`DeleteContext`、路径归一化 `_norm_key`、保护判定 `delete_block_reason` | 仅标准库 |
| 系统接口 | `engine/winapi.py` | `is_admin`、DPI、`list_drives`、`get_disk_usage`、还原点、回收站（SHFileOperationW / SHEmptyRecycleBinW） | targets |
| 文件操作 | `engine/fs_ops.py` | 路径展开、`human_size`、原子复制、安全删除、目录统计、scandir 并发遍历、**唯一删除入口** `delete_one`/`delete_many`（兼容包装 `delete_path`/`delete_paths`） | targets、winapi |
| 扫描 | `engine/scanner.py` | 扫描策略（野生临时 / 应用缓存 / 保留最新 / 命令类）与 `Scanner` | targets、fs_ops |
| 执行 | `engine/cleaner.py` | `Cleaner`：按会话白名单与策略调用删除入口并汇总 | targets、fs_ops、scanner |
| 分析 | `engine/analyzer.py` | `Analyzer`：大文件 / 文件夹大小 / 重复文件 | fs_ops |
| 会话装配 | `engine/session.py` | `CleanSession`、`prepare_clean_session`（GUI 与 CLI **唯一**装配入口） | targets、winapi、fs_ops、scanner |
| 命令行 | `engine/cli.py` | `run_cli`、`run_headless`、`--scan/--clean/--profile`、`_safe_print` | 以上全部 |
| 界面 | `ui/theme/palette.py`、`ui/components/*`、`ui/pages/*`、`ui/app.py`、`ui/legacy_app.py` | 配色令牌、Tk 组件、八个页面、应用骨架与旧版回退窗口 | `engine/*` 与 `ui/*` 自身，**不 import cleaner** |
| 入口壳 | `cleaner.py` | `main()`、`if __name__`、全部旧名字再导出（UI 名字惰性导入） | engine、ui（惰性） |

依赖方向（单向，无环）：

```
targets ← winapi ← fs_ops ← scanner ← cleaner / analyzer ← session ← cli
                                                          ↖ ui/*（只读依赖 engine）
cleaner.py（薄壳）→ engine/* + ui/*（ui 仅在 main() 内惰性导入）
```

### 6.2 约束

1. **`engine/*` 不得 `import tkinter`，也不得 `import ui.*`**；`cleaner.py` 不含任何 Tk 类，
   UI 名字（`WC` / `CURRENT_THEME` / 四个 Tab / `MainWindow` / `TK_AVAILABLE` …）由模块级
   `__getattr__` 惰性提供，因此「无 tkinter 解释器 `import cleaner`」始终成立（`tests/static/test_engine_import.py`）。
2. **业务逻辑不下沉到 `ui/`**：页面只做布局与交互，扫描 / 装配 / 删除 / 保护判定一律调用 `engine/*`；
   页面里的 `delete_paths()` 等调用是唯一允许的写操作入口。
3. **本机清理规则只进 `machine_profile.py`**：`engine/targets.py` 与 `_CLEAN_TARGET_SPECS` 不写死个人路径。
4. **删除只走一个入口**：`engine/fs_ops.py` 的 `delete_one`/`delete_many`；`os.remove` / `unlink` /
   `rmtree` / `SHFileOperationW` 只允许出现在该文件与 `engine/winapi.py` 的白名单函数内
   （`tests/static/test_single_delete_entry.py` 扫 `cleaner.py` + `engine/` + `ui/`）。
5. **会话内状态不跨进程**：`_DELETE_MODE`（默认回收站）、白名单缓存、保守模式状态都只在内存里，
   不写进 `config.json`。
6. **打桩点在归属模块**：引擎之间的调用使用模块属性（`rules.trash_supported()`、`winapi.move_to_recycle_bin()`），
   便于在 `engine.targets` / `engine.winapi` / `engine.session` 上直接打桩，不在导入期绑定引用。
7. **会重新绑定的全局量按模块属性读取**：`CURRENT_THEME` 在 `apply_theme()` 里被重新绑定，
   界面层统一写 `palette.CURRENT_THEME`，不要 `from ... import CURRENT_THEME`。

