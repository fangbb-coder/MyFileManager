# 测试说明

## 一键跑全部

```powershell
cd D:\Documents\deepseek-harness\default-workspace\MyFileManager
python tests\run_all.py
```

输出每个套件的通过/失败数、耗时，末尾给汇总表；有失败时打印失败明细并返回退出码 1
（可直接用于 CI 或提交前检查）。全套约 3 分钟，大部分时间花在 `test_all` 和
`test_functional` 上（它们会真的建临时目录、跑扫描与删除）。

## 单独跑某套

```powershell
$env:PYTHONIOENCODING="utf-8"      # 中文断言信息不乱码
python tests\test_all.py
```

| 套件 | 覆盖内容 |
|---|---|
| `test_all.py` | 引擎核心、P0 安全（白名单/保护名单/命令白名单）、配置校验 |
| `test_functional.py` | 扫描 → 清理完整链路、删除策略语义 |
| `test_machine_profile.py` | 规则档案：保护前缀、精确豁免、本机清理项、缓存发现 |
| `test_folder_compare.py` | 文件夹同步：差异判定、同步删除、复制 |
| `test_dir_compare.py` | 目录树比较、文本行级 diff、二进制度差异 |
| `test_sync_safety.py` | 同步安全回归：源目录缺失不删目标、扫描出错中止、原子复制 |
| `test_ui_components.py` | 日志缓冲、TaskRunner、删除策略文案 |
| `test_ui_pages.py` | 页面层（替身 core，不依赖 cleaner 可导入） |
| `test_engine_import.py` | 引擎可独立导入（屏蔽 tkinter）、变异测试 |
| `smoke_ui_pages_real_core.py` | 真引擎构造全部八个页面 |

## 标准 unittest 发现

`test_engine_import.py` 是标准 `unittest.TestCase`，可以直接被发现器收集：

```powershell
python -m unittest discover -s tests -p "test_engine_*.py" -v
```

其余套件用的是项目自研 runner（历史原因，输出格式是 `通过: N 失败: M`），
`run_all.py` 两种格式都能解析。

## Windows / Linux

大部分用例是纯逻辑，Linux 上也能跑。依赖 Windows 特有能力
（`ctypes.windll`、`SHFileOperationW`、DISM、`winreg`）的用例会在
非 Windows 平台自动 skip 或在断言里直接跳过。

引擎本身零 tkinter 依赖，所以即使目标环境没有 GUI 库，引擎逻辑测试也能跑：

```powershell
python -c "import sys; sys.modules['tkinter']=None; import engine; print(len(engine.CLEAN_TARGETS))"
```

## 写新测试的约定

1. **不要**在测试里写死 `cleaner.py` 的实现位置。引擎已迁到 `engine/`，
   静态断言请用 `test_all.py` 里的 `read_impl_source()`（合并 cleaner.py + engine/）。
2. mock 引擎函数时用 `impl_module(func)` 取真实宿主模块，而不是硬编码 `"cleaner.xxx"`。
3. 涉及文件删除的用例一律用 `tempfile.mkdtemp()` 隔离，绝不碰真实系统目录。
4. 断言要说明「为什么这条不能退」——参考 `test_machine_profile.py` 里
   「精确豁免优先于目录保护」那条的写法。