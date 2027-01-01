# -*- mode: python ; coding: utf-8 -*-
# =============================================================================
# D:\程序\C盘清理工具\cleaner.spec
# -----------------------------------------------------------------------------
# 用途: PyInstaller 打包配置,把 cleaner.py 打包为单文件 GUI 可执行程序
# 生成命令: pyinstaller --clean --noconfirm cleaner.spec
# 由 build.bat 调用,通常不需要手动运行
#
# 设计要点:
#   - name='文件管理大师V1.0' : 集成版 exe 文件名
#   - onefile=True        : 单文件发布,便于用户分发
#   - noconsole=True      : GUI 程序,不显示控制台窗口
#   - uac_admin=False     : 不强制提权(2026-12-19 起),启动不再弹 UAC
#   - icon='app.ico'      : 应用图标
#   - datas=[]            : 无外部资源(所有路径都来自 Windows 系统)
#   - hiddenimports=[...] : 函数内动态 import,AST 分析不到,必须显式列出
#   - upx=True            : 启用 UPX 压缩(若不可用,pyinstaller 会自动跳过)
#
# 更新历史:
#   2026-09-06  适配 core-refactor 新增模块: base64, logging, logging.handlers,
#                dataclasses, enum
#   2026-09-07  v3.3.2 修复: 加 collect_data_files('tkinter') 自动收集 init.tcl/tk.tcl,
#                excludes=['tests','unittest','pytest'] 防止测试代码污染 exe 名空间
#   2026-10-22  v4.0.0 本机档案: 加 machine_profile 隐藏导入(本机保护名单/专属清理项),
#                否则 exe 会退化成通用模式、丢掉全部本机规则
#   2026-12-19  v1.0 通用版: uac_admin 改为 False(启动不再弹 UAC);
#                高级档系统操作改为运行时按 is_admin() 判断并提示
# =============================================================================

from PyInstaller.utils.hooks import collect_submodules, collect_data_files

block_cipher = None

# 收集 tkinter 子模块(子模块不会自动包含)
tkinter_submodules = collect_submodules('tkinter')

# 收集所有 stdlib 动态 import,确保 pyinstaller 不漏
hiddenimports = [
    # ---- 函数内动态 import (cleaner.py 实际出现位置) ----
    'fnmatch',                            # cleaner.py:1916
    'traceback',                          # cleaner.py:3502/3510/4366
    'collections',                        # 顶层依赖
    'collections.defaultdict',            # cleaner.py:4322
    'json',                               # cleaner.py:4521/4533 (顶层也有,双保险)
    # ---- tkinter 相关 (cleaner.py:2766-2767) ----
    'tkinter',
    'tkinter.ttk',
    'tkinter.messagebox',
    'tkinter.scrolledtext',
    'tkinter.filedialog',
    *tkinter_submodules,
    # ---- core-refactor 新增顶层模块 (cleaner.py:28-30, 92-93) ----
    'base64',                             # EncodedCommand 注入防御
    'logging',                            # 统一日志
    'logging.handlers',                   # RotatingFileHandler
    'dataclasses',                        # CleanTarget
    'enum',                               # 枚举基类
    # ---- stdlib 顶层 (虽然会自动发现,显式列出便于审计) ----
    'os', 'sys', 'shutil', 'ctypes',
    'threading', 'subprocess', 'time',
    're', 'gc', 'hashlib', 'queue',
    'pathlib',
    'datetime',
    'concurrent.futures',
    # ---- v4.0.0 本机档案 ----
    'machine_profile',            # 本机保护名单 / 本机专属清理项 / 缓存发现规则
    'file_sync',                  # 文件夹同步 / 目录比较 / 跨目录相同文件比对
    'fm_utils',                   # 文件信息 / 哈希 / 复制 / 忽略规则
    'dir_compare',                # Beyond Compare 风格目录树比较 / 文本二进制内容比较
    # ---- 新版 UI 包(ui.app 在 main() 内动态导入,静态分析不到) ----
    *collect_submodules('ui'),
    # ---- 引擎层包(cleaner.py 顶层导入,静态分析可发现;显式列出便于审计) ----
    *collect_submodules('engine'),
]

a = Analysis(
    ['cleaner.py'],
    pathex=[SPECPATH],
    binaries=[],
    datas=collect_data_files('tkinter'),  # 自动收集 init.tcl / tk.tcl / tcl8 / tk8(v3.3.2 修复 Tcl_InitError)
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # v3.3.2 修复:防止测试代码 + mock 框架污染 exe 主进程命名空间
        # (之前打包误把 tests/ 一并纳入,触发 Tcl_InitError 的误导性 traceback)
        'tests',
        'unittest',
        'pytest',
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='文件管理大师V1.0',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,                   # UPX 压缩 (系统无 UPX 时 pyinstaller 自动跳过)
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,              # noconsole
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    # [UAC] 不再强制管理员权限。
    # 用户级清理(临时文件、浏览器缓存、开发工具缓存)不需要提权;
    # 只有 advanced 档(WinSxS 组件存储 / 关闭休眠 / 卷影副本)需要,
    # 那部分在运行时按 is_admin() 判断并给出明确提示。
    # 强制提权会让每次启动都弹 UAC,是通用工具最招人烦的行为。
    uac_admin=False,
    uac_uiaccess=False,
    # [ICON] 应用图标
    icon='app.ico',
)
