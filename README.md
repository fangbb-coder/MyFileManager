# 绿色垃圾文件清理器 · 本机专用版

Windows C 盘深度清理工具，单文件 exe，双击即用。

**v4.0.0 起内置「本机档案」** —— 按这台电脑实测定制，不是通用模板。

---

## 为什么有「本机档案」

2026-10-22 这台机器的 C 盘只剩 5.6 GB（200 GB 盘，已用 97.2%）。
手工扫描 + 脚本清理，净释放 **58.9 GB**，可用空间回到 64.5 GB。

那次实战暴露出通用清理器的三个硬伤，这版逐个解决：

| 实战问题 | 本版解法 |
|---|---|
| 本机装了 100+ 个 Electron/IDE 应用，缓存路径根本维护不动 | 新增 `app_cache` 类型：自动扫描每个应用目录下的 `Cache` / `Code Cache` / `GPUCache` / `Service Worker` 等，单次覆盖 80+ 个缓存目录 |
| 应用升级后旧版本目录越攒越多（Playwright 攒了 10 个 Chromium） | 新增 `keep_newest` 类型：按「家族名-版本号」分组，每组只留版本号最大的 |
| 有些目录**名字像缓存、实际是数据**（Trae 的 AI 对话库 2.7 GB、剪映素材库 1.1 GB、WPS 自动备份、云盘同步文件） | 保护名单升级为**路径前缀级**，不只按扩展名/文件名 |
| 保护名单按目录声明后，同目录下的垃圾（Downloads 里的安装包）被一起挡掉，报告显示 0 释放却像删过 | 新增**精确豁免**机制 + **目标级跳过**，豁免优先级高于目录保护 |

---

## 本机档案

档案在 `machine_profile.py`（与 `cleaner.py` 同目录），**数据驱动**，改完直接生效，不用动引擎代码。

```
machine_profile.py
├── PROTECT_PREFIXES    保护路径前缀(23 条,一律不动)
├── DELETE_ALLOWLIST    精确豁免(8 条,位于受保护目录下但允许删除)
├── MACHINE_TARGETS     本机专属清理项(26 个)
├── CACHE_DIR_NAMES     缓存目录名清单(app_cache 自动发现用)
├── KEEP_NEWEST_RULES   旧版本残留规则
└── LOCKED_APP_HINTS    占用提示(「关闭微信后重跑」)
```

### 保护名单示例

判定依据是「删了会不可恢复」，而不是「看起来像缓存」：

```
%USERPROFILE%\WPSDrive                              企业云盘同步文件 (10.4 GB)
%USERPROFILE%\Yinxiang Biji                        有道云笔记 (3.7 GB)
%ROAMING%\Trae CN\ModularData                      AI 对话历史 database.db (2.7 GB)
%LOCALAPPDATA%\JianyingPro\User Data\SupplysStore  剪映素材库 (1.1 GB)
%ROAMING%\kingsoft\office6                         WPS 配置与文档自动备份
%USERPROFILE%\.minimax  %USERPROFILE%\.mavis       正在运行的 agent 运行时
%LOCALAPPDATA%\hermes                               在用的 hermes-agent 运行时
%LOCALAPPDATA%\Programs                             已安装的软件本体
```

### 精确豁免

位于受保护目录下、但确实是垃圾的路径，列在这里就能删：

```
%USERPROFILE%\Downloads\WorkBuddy-win32-x64-user-5.6.2.39458645-35219ed6.exe
%USERPROFILE%\Downloads\BaiduNetdisk_bdfc4_8.5.5.103_semclickid=..._SS-bdtg102.exe
...
```

> **为什么需要这一栏**：保护名单按**目录**粒度声明，而真实需求常是「这个目录要保，但里面这几个文件是垃圾」。
> 没有豁免机制时，这几个文件会被静默跳过 —— 报告里显示 0 释放，**看起来像删过，实际一个没删**。
> 判定顺序：**扩展名保护 > 精确豁免 > 目录前缀保护**。

### 档案是否匹配本机

```
python cleaner.py --profile
```

会探测本机已装应用（WPS / 微信 / 百度网盘 / 豆包 / Trae / 剪映 / hermes / minimax …），
命中 3 个以上才算「是这台机器」。换机器后需要重新生成档案。

---

## 清理档位

四档（v4.0.0 新增第 4 档）：

| 档位 | 数量 | 默认勾选 | 说明 |
|---|---|---|---|
| 🟢 安全 | 40 | ✓ | 通用项，删除不影响系统功能 |
| ★ 本机专属 | 22 | ✓ | **按本机实测定制**，删了会自动重新下载/生成 |
| 🟡 谨慎 | 30 | ✗ | 会触发重新下载，或删了要重装插件 |
| 🔴 高级 | 15 | ✗ | 系统级操作，不可逆，需二次确认 |

### 本机专属项（部分）

| 清理项 | 实测体积 | 说明 |
|---|---|---|
| WPS 组件下载池 | ~10 GB | 删后 WPS 下次启动按需重新下载 |
| 全部应用缓存（自动发现） | 80+ 目录 | 自动扫描，无需维护路径 |
| Go 模块与编译缓存 | ~3 GB | 下次构建重新拉取 |
| Gradle 缓存与发行包 | ~2.3 GB | 下次构建重新下载 |
| Python 包缓存 (pip/uv/poetry) | ~2.5 GB | 重装时自动重下 |
| 微信小程序插件包与运行组件 | ~2.7 GB | 聊天记录不在此处 |
| 微信开发者工具 小程序编译缓存 | ~1.8 GB | 打开项目时重新生成 |
| 豆包客户端更新包与沙箱 | ~2.2 GB | 客户端自动重新下载 |
| 九问追踪日志 | ~2.9 GB | 纯调试数据 |
| Playwright 浏览器旧版本 | ~3 GB | 只留每系列最新版 |

> ⚠ **2026-10-29 修正**：`WinGet 下载的安装包` 这条清理项已**撤下**。
> `%LOCALAPPDATA%\Microsoft\WinGet\Packages` 不是下载缓存，而是 winget 便携包
> （ffmpeg 等）的**解压安装目录** —— 删掉等于卸掉程序本体，而 `winget list`
> 仍显示「已安装」，软件处于「装着但没有本体」的坏状态（10-22 那次清理已中招，
> 10-29 才发现 ffmpeg/ffprobe 全线消失）。现该路径整体进入保护名单。

### 高级项（v4.0.0 新增）

| 清理项 | 耗时（实测） | 不可逆性 |
|---|---|---|
| WinSxS 组件存储清理 | ~173 s | 已装更新仍可卸载 |
| WinSxS 彻底回收 (ResetBase) | ~37 s | ⚠ **已装更新无法再卸载回滚** |
| Windows 磁盘清理 (cleanmgr) | ~8 s | 带 180 s 超时保护 |
| 系统字体缓存 | <1 s | 直接删文件，**不停 FontCache 服务** |
| 传递优化缓存 | <1 s | 直接删文件，不停 DoSvc 服务 |

> **踩坑记录**：`Stop-Service FontCache -Force` 会**阻塞挂起**，把整条提权清理脚本拖死、进程静默消失。
> 这版改成直接删文件。`cleanmgr` 用 `Start-Process -PassThru` + `WaitForExit(180000)` 加超时。

---

## 命令行模式（无需 GUI）

2026-10-22 的清理就是无头脚本跑完的，所以补了这个模式。

```powershell
# 看本机档案
python cleaner.py --profile

# 只扫描,输出可清理清单
python cleaner.py --scan
python cleaner.py --scan --level local

# 直接清理(非管理员也能跑用户级部分)
python cleaner.py --clean --level local --yes
python cleaner.py --clean --ids machine_wps_addon_pool,machine_app_cache_sweep --yes

# 机器可读输出
python cleaner.py --scan --json
```

| 参数 | 说明 |
|---|---|
| `--profile` | 打印本机档案：探测结果、保护名单、豁免清单 |
| `--scan` | 只扫描不删，输出按体积排序的清单 |
| `--clean` | 执行清理 |
| `--level` | `safe` / `local` / `caution` / `advanced` / `all` |
| `--ids` | 指定清理项 id，逗号分隔 |
| `--json` | 机器可读输出 |
| `--yes` | 免确认 |

**无头模式不强制管理员**。用户级缓存清理不需要提权；只有 `advanced` 档（WinSxS / 组件存储）需要，
非管理员运行时会**明确列出被跳过的项**并提示。

> 打包后的 exe 是 `noconsole` 的，`sys.stdout` 为 `None`。这版做了兜底：
> 输出自动重定向到 `%APPDATA%\GreenCleaner\headless-<时间戳>.txt`，并弹窗给出路径。

---

## 快速开始

**直接双击 `dist\C_Cleaner.exe`**

- 自动弹出 UAC 窗口请求管理员权限（点"是"）
- 无需安装 Python，约 13 MB，任意 Win10/11 机器都能跑
- 可复制到任意位置运行，也可直接发给他人使用

### 命令行开发模式

```powershell
python cleaner.py            # GUI
python cleaner.py --cli      # 交互式 CLI
python cleaner.py --scan     # 无头扫描
```

---

## 核心功能模块

- 🧹 **垃圾清理** — 四档管理，支持全选 / 反选 / 仅安全，实时显示可清理空间
- 📦 **大文件扫描** — 按目录扫描 Top N 大文件，支持扩展名、时间范围、排除目录过滤
- 📂 **文件夹大小** — 递归统计子目录体积，按大小排序，深度可调
- 🔁 **重复文件查找** — 基于 MD5 哈希比对，按组展示，勾选后批量删除

---

## 技术优势

| 特性 | 实现 |
|---|---|
| ⚡ 工作窃取式并行扫描 | N 个 worker 共享任务队列，自动负载均衡，非均衡目录树（如 node_modules）提速 2-5 倍 |
| 📦 批量回收站 API | 多文件合并为一次系统调用，删除速度提升 10 倍以上，全部进回收站可恢复 |
| 📂 单遍目录扫描 | 一次遍历同时收集文件与子目录，相比两遍扫描提速约 2 倍 |
| 🔍 应用缓存自动发现 | 有界 BFS + 缓存目录名识别，1 秒扫完 80+ 个应用的缓存 |
| 🧬 旧版本识别 | 版本号按数字段分元组比较（`9.0 < 10.0`，不是字典序） |
| 🛡 命令注入防御 | 所有系统命令经过白名单校验与字符净化，防止路径注入 |
| 🗂 路径前缀级保护 | 保护的是目录而非文件名，挡得住"名字像缓存、实际是数据"的目录 |
| 🎯 精确豁免 | 豁免优先于目录保护，避免"报告显示 0 释放"的假象 |
| 💾 系统还原点 | 清理前可创建还原点，高级操作前强制创建，出错可回滚 |
| 🚫 文件白名单 | 支持按扩展名和路径前缀配置，保护重要文件不被误删 |

---

## 交互体验

- 实时显示 **C 盘使用率** 与 **可清理空间**
- 异步扫描与清理，UI 全程不卡顿，支持中途取消
- 清理前可勾选 **创建系统还原点** 和 **同时清空回收站**
- 深色 / 浅色主题切换（设置页或主题按钮，切换后保留扫描结果）
- 侧边栏 + 页头 + 页面栈 + 可折叠日志抽屉；专业蓝主色 `#2563EB`
- 概览页展示系统盘使用率与全部磁盘容量；设置页展示权限与保护规则统计
- 列表支持鼠标滚轮；`Ctrl+1~6` 快速切换页面，`F5` 刷新当前页
- 跳过被占用文件，失败不崩溃，日志区记录所有操作

---

## 使用建议

1. 首次使用建议先勾选「安全」+「本机专属」跑一次，再按需选择「谨慎」档
2. 清理浏览器 / 微信缓存前请先关闭对应程序，否则文件被占用（报告会提示关哪个）
3. 高级项（WinSxS ResetBase、Windows.old、卷影副本）删除后无法恢复，请仔细阅读说明
4. 清理后建议重启一次，部分系统缓存需重启才彻底释放
5. 换了机器 → 先跑 `--profile` 看档案是否还匹配，不匹配就重新生成 `machine_profile.py`

---

## 重新打包（开发者）

双击 `build.bat`，自动完成：

1. 检测 Python 与 PyInstaller（缺失则自动安装）
2. 复制源码到临时英文路径（规避 PyInstaller 中文路径问题）
3. 执行 PyInstaller 打包
4. 将 `C_Cleaner.exe` 复制回 `dist\` 目录

或直接：

```powershell
python -m PyInstaller --clean --noconfirm cleaner.spec
```

---

## 项目结构

```
C盘清理工具/
├── cleaner.py           # 主程序（扫描 + 清理 + GUI + 无头 CLI）
├── machine_profile.py   # 本机档案（保护名单 / 本机专属项 / 缓存发现规则）
├── cleaner.spec         # PyInstaller 打包配置
├── ui/                  # 新版桌面 UI（主题 / 组件 / 页面 / 主窗口）
│   ├── app.py           # MainWindow：侧边栏 + 页头 + 页面栈 + 日志抽屉
│   ├── theme/           # tokens / styles / recolor
│   ├── components/      # 按钮 / 卡片 / 侧边栏 / 页头 / 进度 / 日志抽屉 / 对话框
│   └── pages/           # 概览 / 垃圾清理 / 大文件 / 文件夹大小 / 重复文件 / 设置
├── UI_AUDIT.md          # UI 审计（改造前现状与问题）
├── DESIGN.md            # 设计系统（颜色 / 字体 / 间距 / 组件规格）
├── CHANGES.md           # 本次 UI 重做的修改文件清单
├── 运行.bat              # 一键启动（Python 开发模式）
├── 打包.bat / build.bat  # 一键打包成 exe
├── app.ico              # 应用图标
├── tests/
│   ├── test_all.py              # 主测试套件
│   ├── test_machine_profile.py  # 本机档案 / 新引擎能力测试
│   └── test_utils.py, mocks.py
└── dist/
    └── C_Cleaner.exe    # 打包好的单文件 exe
```

---

## 常见问题

**Q：双击 exe 没反应？**
A：查看任务管理器是否有 `C_Cleaner.exe` 进程。如有，说明 GUI 已启动，可能被其他窗口遮挡；如无，右键 exe →「以管理员身份运行」。

**Q：Windows 提示「已保护你的电脑」？**
A：这是 SmartScreen 对未签名 exe 的正常提示，点「更多信息」→「仍要运行」即可。

**Q：杀毒软件报毒？**
A：PyInstaller 单文件打包的 exe 偶有误报，属正常现象，添加信任即可。

**Q：某个清理项显示「0 释放」，但那里明明有文件？**
A：多半是被保护名单挡掉了。跑 `python cleaner.py --profile` 看保护前缀；
如果确实要删那个文件，把它加进 `machine_profile.py` 的 `DELETE_ALLOWLIST`（精确豁免）。

**Q：一次能清理多少空间？**
A：本机实测：2026-10-22 首次深度清理释放 58.9 GB。通用场景下普通用户 8-25 GB，重度用户 30-80 GB。

**Q：如何添加新的清理项？**
A：两种方式：
- **通用项**：编辑 `cleaner.py` 的 `_CLEAN_TARGET_SPECS` 列表。
- **本机项**：编辑 `machine_profile.py` 的 `MACHINE_TARGETS`（推荐，规则和代码分离）。
