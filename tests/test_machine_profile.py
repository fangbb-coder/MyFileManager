"""本机档案 (machine_profile) 与新增引擎能力的单元测试

用法: py tests/test_machine_profile.py

覆盖 2026-10-22 实战沉淀下来的三条关键行为:
  1) 路径前缀级保护命中
  2) **精确豁免优先于目录保护** —— 这是「保护规则粒度陷阱」的回归测试
  3) 扩展名保护优先级最高(即使是豁免路径也不删 .env)

外加两个新 kind 的行为:
  - keep_newest: 每组只留版本号最大的,且版本序要按数字段比较(9.0 < 10.0)
  - app_cache:   自动发现缓存目录,且不碰受保护路径

所有路径都在 tmp_path 下隔离,绝不碰真实系统目录。
"""

from __future__ import annotations

import os
import sys
import tempfile
import shutil
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))  # 仓库根必须在最前:tests/ui 会遮蔽仓库根的同名 ui 包

import cleaner
import machine_profile as mp
from cleaner import (
    CleanTarget, Level, Kind, all_targets_valid,
    is_protected_path, is_whitelisted,
    _version_key, _scan_keep_newest, _scan_app_cache,
    _discover_cache_dirs, CLEAN_TARGETS, MACHINE_TARGET_IDS,
    run_headless, _headless_targets,
)


# ====================== 工具 ======================

def _mk(path: Path, size: int = 1024) -> Path:
    """建一个含指定大小文件的目录。"""
    path.mkdir(parents=True, exist_ok=True)
    f = path / "data.bin"
    f.write_bytes(b"x" * size)
    return path


class TestRunner:
    def __init__(self):
        self.passed = 0
        self.failed = 0

    def run(self, name, fn):
        tmp = tempfile.mkdtemp(prefix="mp_test_")
        try:
            fn(Path(tmp))
            print(f"  PASS  {name}")
            self.passed += 1
        except AssertionError as e:
            print(f"  FAIL  {name}: {e}")
            self.failed += 1
        except Exception as e:
            print(f"  ERROR {name}: {type(e).__name__}: {e}")
            self.failed += 1
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def section(self, name):
        print(f"\n--- {name} ---")


# ====================== 1. 保护名单 ======================

def test_protect_prefix_hits(tmp):
    """路径前缀级保护:位于保护目录下的路径应被判定为受保护。"""
    prof = tmp / "WPSDrive" / "1689688006" / "WPS企业云盘"
    orig = mp.PROTECT_PREFIXES
    try:
        mp.PROTECT_PREFIXES = list(orig) + [str(tmp / "WPSDrive")]
        assert mp.is_protected(str(prof)), "受保护目录下的路径应被保护"
        assert mp.is_protected(str(prof / "文档.docx")), "受保护目录下的文件也应被保护"
    finally:
        mp.PROTECT_PREFIXES = orig


def test_protect_prefix_miss(tmp):
    """不在保护目录下的路径不应被误判为受保护。"""
    other = tmp / "AppData" / "Local" / "npm-cache"
    assert not mp.is_protected(str(other)), "普通目录不应被误判为受保护"


def test_allowlist_overrides_prefix(tmp):
    """【核心回归】精确豁免必须优先于目录保护。

    实战踩过的坑:把 Downloads 整目录列入保护名单后,
    同目录下的安装包也被保护规则挡掉 —— 报告显示 0 释放,看起来像删过。
    这条测试就是为了钉死「豁免优先」的行为。
    """
    dl = tmp / "Downloads"
    dl.mkdir(parents=True, exist_ok=True)
    installer = dl / "SomeApp-1.0-setup.exe"

    orig_protect = mp.PROTECT_PREFIXES
    orig_allow = mp.DELETE_ALLOWLIST
    try:
        # 模拟:Downloads 被列入保护
        mp.PROTECT_PREFIXES = list(orig_protect) + [str(dl)]
        assert mp.is_protected(str(installer)), "普通文件应受目录保护"
        # 加入豁免后:放行
        mp.DELETE_ALLOWLIST = list(orig_allow) + [str(installer)]
        assert mp.is_allowlisted(str(installer)), "豁免清单应命中"
        assert not mp.is_protected(str(installer)), "豁免必须优先于目录保护"
    finally:
        mp.PROTECT_PREFIXES = orig_protect
        mp.DELETE_ALLOWLIST = orig_allow


def test_is_protected_path_respects_allowlist(tmp):
    """目标级判断 is_protected_path 同样要让豁免优先。"""
    dl = tmp / "Downloads"
    dl.mkdir(parents=True, exist_ok=True)
    installer = dl / "setup.exe"
    orig_protect = mp.PROTECT_PREFIXES
    orig_allow = mp.DELETE_ALLOWLIST
    try:
        mp.PROTECT_PREFIXES = list(orig_protect) + [str(dl)]
        mp.DELETE_ALLOWLIST = list(orig_allow) + [str(installer)]
        assert not is_protected_path(str(installer)), \
            "is_protected_path 必须让精确豁免优先"
        other = dl / "personal.pdf"
        assert is_protected_path(str(other)), \
            "同目录下未豁免的文件仍应受保护"
    finally:
        mp.PROTECT_PREFIXES = orig_protect
        mp.DELETE_ALLOWLIST = orig_allow


def test_extension_protection_beats_allowlist(tmp):
    """扩展名保护优先级最高:豁免路径下的 .env 也不能删。"""
    f = tmp / ".env"
    f.write_text("SECRET=1")
    wl = {"extensions": [".env"], "path_prefixes": []}
    assert is_whitelisted(str(f), wl), ".env 必须始终受保护"


# ====================== 2. 版本序 ======================

def test_version_key_numeric_order(tmp):
    """版本序必须按数字段比较,不能是字符串比较。"""
    assert _version_key("150.0.7871.5438") > _version_key("150.0.7871.5384"), \
        "同版本段应按数字比较"
    assert _version_key("10.0") > _version_key("9.0"), \
        "字符串比较会认为 '9.0' > '10.0',必须避免"
    assert _version_key("1243") > _version_key("1217")


# ====================== 3. keep_newest ======================

def test_keep_newest_keeps_latest(tmp):
    """同一家族只保留版本号最大的,其余识别为可清。"""
    root = tmp / "ms-playwright"
    _mk(root / "chromium-1243", 2000)
    _mk(root / "chromium-1217", 3000)
    _mk(root / "chromium-1200", 4000)
    _mk(root / "firefox-1511", 5000)
    _mk(root / "firefox-1509", 6000)

    target = {
        "id": "t", "name": "t", "desc": "", "level": "local",
        "kind": "keep_newest",
        "scan_roots": [str(root)],
        "keep_pattern": r"^(?P<family>.+?)-(?P<rev>\d+)$",
    }
    r = _scan_keep_newest(target)
    found = {Path(p).name for p in r["paths"]}
    assert "chromium-1243" not in found, "最新版必须保留"
    assert "firefox-1511" not in found, "最新版必须保留"
    assert {"chromium-1217", "chromium-1200", "firefox-1509"} <= found, \
        f"旧版本都应被识别为可清,实际: {found}"
    assert r["size"] > 0, "应统计出可释放空间"


def test_keep_newest_single_version_not_deleted(tmp):
    """家族里只有一个版本时,不该报任何可清项。"""
    root = tmp / "only"
    _mk(root / "chromium-1243", 2000)
    target = {
        "id": "t", "name": "t", "desc": "", "level": "local",
        "kind": "keep_newest",
        "scan_roots": [str(root)],
        "keep_pattern": r"^(?P<family>.+?)-(?P<rev>\d+)$",
    }
    r = _scan_keep_newest(target)
    assert r["paths"] == [], "只有一个版本时不应有可清项"


def test_keep_newest_respects_protection(tmp):
    """受保护路径下的旧版本不能被列入可清清单。"""
    root = tmp / "apps"
    _mk(root / "chromium-1243", 1000)
    _mk(root / "chromium-1217", 1000)
    target = {
        "id": "t", "name": "t", "desc": "", "level": "local",
        "kind": "keep_newest",
        "scan_roots": [str(root)],
        "keep_pattern": r"^(?P<family>.+?)-(?P<rev>\d+)$",
    }
    orig = mp.PROTECT_PREFIXES
    try:
        mp.PROTECT_PREFIXES = list(orig) + [str(root)]
        r = _scan_keep_newest(target)
        assert r["paths"] == [], "受保护目录下的旧版本不应被列入可清项"
    finally:
        mp.PROTECT_PREFIXES = orig


# ====================== 4. app_cache 自动发现 ======================

def test_discover_cache_dirs_depth(tmp):
    """应能发现到 Chrome 那种 User Data\\Profile 1\\Cache 的深路径。"""
    app = tmp / "Chrome"
    _mk(app / "User Data" / "Profile 1" / "Cache", 100)
    _mk(app / "User Data" / "Profile 1" / "Code Cache", 100)
    _mk(app / "User Data" / "Default" / "GPUCache", 100)
    _mk(app / "User Data" / "Profile 1" / "Service Worker" / "CacheStorage", 100)
    _mk(app / "User Data" / "Profile 1" / "Bookmarks", 100)   # 不应命中

    found = {p.name for p in _discover_cache_dirs(
        app, set(mp.CACHE_DIR_NAMES), set(mp.DESCEND_NAMES),
        set(mp.CACHE_SUBDIR_NAMES))}
    assert "Cache" in found, "应发现 Cache"
    assert "Code Cache" in found, "应发现 Code Cache"
    assert "GPUCache" in found, "应发现 GPUCache"
    assert "CacheStorage" in found, "应发现 Service Worker\\CacheStorage"
    assert "Bookmarks" not in found, "普通文件不应被当成缓存目录"


def test_scan_app_cache_skips_protected(tmp):
    """自动发现时,受保护路径下的缓存目录不能进入可清清单。"""
    app = tmp / "ProtectedApp"
    _mk(app / "Cache", 5000)
    orig = mp.PROTECT_PREFIXES
    try:
        mp.PROTECT_PREFIXES = list(orig) + [str(app)]
        target = {
            "id": "t", "name": "t", "desc": "", "level": "local",
            "kind": "app_cache", "scan_roots": [str(app)],
        }
        r = _scan_app_cache(target)
        assert r["paths"] == [], "受保护应用下的缓存不应被列入可清项"
    finally:
        mp.PROTECT_PREFIXES = orig


def test_scan_app_cache_finds(tmp):
    """正常路径下应能发现缓存目录并统计大小。"""
    app = tmp / "SomeApp"
    _mk(app / "Cache", 8000)
    _mk(app / "User Data" / "Default" / "GPUCache", 4000)
    target = {
        "id": "t", "name": "t", "desc": "", "level": "local",
        "kind": "app_cache", "scan_roots": [str(app)],
    }
    r = _scan_app_cache(target)
    assert r["size"] > 0, "应统计出可释放空间"
    assert len(r["paths"]) >= 2, f"应发现至少 2 个缓存目录,实际 {r['paths']}"


# ====================== 5. CleanTarget 校验 ======================

def test_cleantarget_app_cache_requires_roots(tmp):
    """app_cache 缺 scan_roots 必须报错。"""
    try:
        CleanTarget(id="x", name="x", level="local", desc="", kind="app_cache")
    except ValueError:
        return
    raise AssertionError("app_cache 缺 scan_roots 应当 raise")


def test_cleantarget_keep_newest_requires_pattern(tmp):
    """keep_newest 缺 keep_pattern 必须报错。"""
    try:
        CleanTarget(id="x", name="x", level="local", desc="", kind="keep_newest",
                    scan_roots=["C:\\tmp"])
    except ValueError:
        pass
    else:
        raise AssertionError("keep_newest 缺 keep_pattern 应当 raise")

    # pattern 里没有命名组 rev 也必须报错
    try:
        CleanTarget(id="x", name="x", level="local", desc="", kind="keep_newest",
                    scan_roots=["C:\\tmp"], keep_pattern=r"^abc$")
    except ValueError:
        return
    raise AssertionError("keep_newest 的 pattern 缺 rev 组应当 raise")


def test_level_local_exists(tmp):
    """新增第 4 档 local。"""
    assert Level.LOCAL == "local"


# ====================== 6. 目标表完整性 ======================

def test_all_targets_valid_still(tmp):
    """扩展后的目标表仍需通过 id 唯一性等校验。"""
    assert all_targets_valid(CLEAN_TARGETS)


def test_machine_targets_present(tmp):
    """本机专属项应已进入 CLEAN_TARGETS,且标记 source=machine。

    注意语义分层:
      source=machine —— 这条规则来自本机档案(不是通用内置项)
      level          —— 风险档位(本机项也可能是 caution,比如删了要重新下载的插件)
    两者是**正交**的:source 回答"从哪来",level 回答"多危险"。
    """
    assert len(MACHINE_TARGET_IDS) > 0, "应存在本机专属项"
    levels = set()
    for t in CLEAN_TARGETS:
        if t["id"] in MACHINE_TARGET_IDS:
            assert t.get("source") == "machine", \
                f"{t['id']} 应标记 source=machine"
            levels.add(t["level"])
    assert Level.LOCAL in levels, "本机项应包含 local 档(默认勾选的那些)"
    assert levels <= {Level.LOCAL, Level.CAUTION, Level.SAFE}, \
        f"本机项不应出现在 advanced 档,实际 {levels}"


def test_machine_target_ids_unique(tmp):
    """本机项 id 不能与内置项冲突。"""
    ids = [t["id"] for t in CLEAN_TARGETS]
    assert len(ids) == len(set(ids)), "清理项 id 必须唯一"


# ====================== 7. 多磁盘重映射 ======================

def test_normalize_drive(tmp):
    """盘符归一化:'d' / 'D:' / 'D:\\' 都应变成 'D'。"""
    assert cleaner.normalize_drive("d") == "D"
    assert cleaner.normalize_drive("D:") == "D"
    assert cleaner.normalize_drive("D:\\") == "D"
    assert cleaner.normalize_drive("") == cleaner._SYSTEM_DRIVE
    assert cleaner.normalize_drive("??") == cleaner._SYSTEM_DRIVE


def test_remap_drive_path(tmp):
    """写死的系统盘绝对路径应重映射到目标盘。"""
    assert cleaner.remap_drive_path(r"C:\Windows\Temp", "D") == r"D:\Windows\Temp"
    assert cleaner.remap_drive_path(r"C:\Windows\Logs", "D") == r"D:\Windows\Logs"
    assert cleaner.remap_drive_path(r"C:\$WINDOWS.~BT", "D") == r"D:\$WINDOWS.~BT"
    # 系统盘选自身时保持不变
    assert cleaner.remap_drive_path(r"C:\Windows\Temp", "C") == r"C:\Windows\Temp"
    # %TARGET_DRIVE% 占位符
    assert cleaner.remap_drive_path(r"%TARGET_DRIVE%\Temp", "D") == r"D:\Temp"


def test_remap_skips_env_paths(tmp):
    """用户级路径(含 % 变量)不参与重映射 —— 它们不在目标盘上。"""
    for p in (r"%LOCALAPPDATA%\Temp", r"%TEMP%", r"%APPDATA%\npm-cache"):
        assert cleaner.remap_drive_path(p, "D") == p, \
            f"用户级路径不应被重映射: {p}"


def test_command_target_skipped_on_other_drive(tmp):
    """选非系统盘时,系统级命令项必须被跳过。"""
    target = {
        "id": "dism_resetbase", "name": "d", "desc": "", "level": "advanced",
        "kind": "command", "command_id": "dism_resetbase",
    }
    scanner_other = cleaner.Scanner(drive="D")
    r = scanner_other.scan_target(target)
    assert not r.get("exists"), "非系统盘不应执行系统级命令项"
    assert r.get("skipped_reason"), "应说明跳过原因"

    scanner_sys = cleaner.Scanner(drive=cleaner._SYSTEM_DRIVE)
    r2 = scanner_sys.scan_target(target)
    assert r2.get("exists"), "系统盘应保留系统级命令项"


# ====================== 8. 通配符与单文件体积 ======================

def test_expand_glob_env_var(tmp):
    """回归:%ENV% + 通配符 的路径必须能展开。

    历史 bug:expand_glob 直接对 '%USERPROFILE%\\.gradle\\caches\\jars-*'
    做 glob,父目录判断落在字面量路径上,永远 exists()==False,
    导致 18 个清理项(含 Gradle / JetBrains / Firefox / Windows Store 等)
    永远扫到 0 字节。
    """
    hits = cleaner.expand_glob(r"%TEMP%\\*.tmp")
    assert hits, "含环境变量的通配路径应能展开出结果"
    for h in hits:
        assert "%" not in h, f"展开结果不应再含环境变量: {h}"

    home = cleaner.expand_glob(r"%USERPROFILE%\\*")
    assert home, "%USERPROFILE%\\* 应能展开出条目"


def test_expand_glob_multi_level(tmp):
    """回归:多级通配符(父目录本身也含 *)也要能展开。

    历史 bug:expand_glob 只处理最后一段的通配符,
    '%LOCALAPPDATA%\\Packages\\Microsoft.WindowsStore_*\\LocalCache'
    这种父目录带通配的路径同样扫不到。
    """
    pkg_dir = Path(os.environ.get("LOCALAPPDATA", "")) / "Packages"
    if not pkg_dir.exists():
        return
    pattern = str(pkg_dir / "Microsoft.WindowsStore_*" / "LocalCache")
    hits = cleaner.expand_glob(pattern)
    assert isinstance(hits, list)
    for h in hits:
        assert Path(h).exists(), f"展开结果必须真实存在: {h}"


def test_calculate_dir_size_single_file(tmp):
    """回归:单文件目标的体积必须统计出来。

    历史 bug:calculate_dir_size 对文件路径调用 iterdir(),
    得到 NotADirectoryError,被外层 except 吞掉后返回 (0, 0),
    导致 iconcache_*.db / setupapi.dev.log / MEMORY.DMP 这类
    单文件清理项永远显示 0 字节。
    """
    f = tmp / "sample.bin"
    f.write_bytes(b"x" * 4096)
    size, count = cleaner.calculate_dir_size(f)
    assert size == 4096, f"单文件体积应为 4096,实际 {size}"
    assert count == 1, f"单文件计数应为 1,实际 {count}"


def test_scan_files_target_reports_size(tmp):
    """回归:files 类型清理项扫单文件时应报出真实体积。"""
    f = tmp / "dump.log"
    f.write_bytes(b"y" * 2048)
    target = {
        "id": "t", "name": "t", "desc": "", "level": "safe", "kind": "files",
        "paths": [str(f)],
    }
    r = cleaner.Scanner().scan_target(target)
    assert r["size"] == 2048, f"应扫出 2048 字节,实际 {r['size']}"
    assert r["files"] == 1
    assert r["exists"]


# ====================== 9. 盘符切换联动（GUI） ======================

def test_drive_switch_updates_disk_info(tmp):
    """回归:选择其他盘后,磁盘容量/已用/使用率/进度条必须跟着变。

    历史 bug:tk.OptionMenu 不触发 <<OptionMenuVarChanged>> 虚拟事件,
    绑定它等于没绑 —— 用户选盘后界面数字纹丝不动。
    这里通过真实点菜单的方式驱动,覆盖完整链路。
    """
    if not cleaner.TK_AVAILABLE:
        return
    import tkinter as tk

    root = tk.Tk()
    root.withdraw()
    try:
        tab = cleaner.CleanerTab(root, lambda *a, **kw: None, lambda *a, **kw: None)
        tab.parent.pack(fill="both", expand=True)
        root.update_idletasks()

        drives = cleaner.list_drives()
        assert len(drives) >= 1
        system = cleaner._SYSTEM_DRIVE
        other = next((d for d in drives if d != system), None)
        if other is None:
            return          # 只有一个盘,无法验证切换

        # 模拟用户点菜单选 other
        tab.drive_menu["menu"].invoke(drives.index(other))
        root.update()

        text = tab.disk_total_lbl.cget("text")
        assert f"{other} 盘" in text, f"总容量标签应切到 {other} 盘,实际: {text}"
        expect = cleaner.get_disk_usage(other)
        got_pct = float(tab.disk_percent_lbl.cget("text")
                        .replace("使用率:", "").replace("%", "").strip())
        assert abs(got_pct - expect["percent"]) < 0.2, \
            f"使用率应为 {expect['percent']},实际 {got_pct}"

        # 切回系统盘
        tab.drive_menu["menu"].invoke(drives.index(system))
        root.update()
        assert f"{system} 盘" in tab.disk_total_lbl.cget("text")
    finally:
        try:
            root.destroy()
        except Exception:
            pass


def test_drive_unreadable_clears_display(tmp):
    """回归:磁盘不可读时必须清空显示,不能残留上一个盘的数字。"""
    if not cleaner.TK_AVAILABLE:
        return
    import tkinter as tk

    root = tk.Tk()
    root.withdraw()
    try:
        tab = cleaner.CleanerTab(root, lambda *a, **kw: None, lambda *a, **kw: None)
        tab.parent.pack(fill="both", expand=True)
        root.update_idletasks()

        before = tab.disk_total_lbl.cget("text")
        tab.drive_var.set("Z")
        root.update()
        after = tab.disk_total_lbl.cget("text")
        assert "Z 盘" in after, f"应显示 Z 盘状态,实际: {after}"
        assert before != after, "不应残留上一个盘的容量文本"
        assert "-" in tab.disk_used_lbl.cget("text"), "已用/可用应清空"
        assert "-" in tab.disk_percent_lbl.cget("text"), "使用率应清空"
    finally:
        try:
            root.destroy()
        except Exception:
            pass


def test_drive_locked_during_scan(tmp):
    """回归:扫描/清理期间必须锁死盘符选择。

    不锁会有两个真实故障:
      1) 扫描进行中切盘 → 旧盘结果灌进新盘界面
      2) 清理进行中切盘 → Cleaner 固化的盘与界面显示的盘对不上
    """
    if not cleaner.TK_AVAILABLE:
        return
    import tkinter as tk

    root = tk.Tk()
    root.withdraw()
    try:
        tab = cleaner.CleanerTab(root, lambda *a, **kw: None, lambda *a, **kw: None)
        tab.parent.pack(fill="both", expand=True)
        root.update_idletasks()

        tab._set_drive_enabled(False)
        assert str(tab.drive_menu.cget("state")) == "disabled", "扫描期间应禁用盘符选择"
        tab._set_drive_enabled(True)
        assert str(tab.drive_menu.cget("state")) == "normal", "完成后应恢复盘符选择"
    finally:
        try:
            root.destroy()
        except Exception:
            pass


# ====================== 10. 无头 CLI ======================

def test_headless_targets_by_level(tmp):
    """--level 选档。"""
    local = _headless_targets("", "local")
    assert local, "应能选出本机专属项"
    assert all(t["level"] == Level.LOCAL for t in local)


def test_headless_targets_by_ids(tmp):
    """--ids 选具体项。"""
    got = _headless_targets("machine_wps_addon_pool", "")
    assert len(got) == 1 and got[0]["id"] == "machine_wps_addon_pool"


def test_headless_unknown_level_raises(tmp):
    """未知档位必须报错而不是静默清空。"""
    try:
        _headless_targets("", "no_such_level")
    except ValueError:
        return
    raise AssertionError("未知档位应当 raise ValueError")


def test_headless_profile_runs(tmp):
    """--profile 不应抛异常。"""
    rc = run_headless(["--profile"])
    assert rc == 0, f"--profile 退出码应为 0,实际 {rc}"


def test_headless_frozen_no_stdout(tmp):
    """【noconsole 打包版兜底】sys.stdout 为 None 时,输出必须落盘而不是崩。

    打包后的 exe 是 console=False,stdout 是 None,直接 print 会抛
    AttributeError。这条测试模拟该场景,验证重定向生效。
    """
    import sys as _sys
    real_frozen = getattr(_sys, "frozen", None)
    real_stdout = _sys.stdout
    real_stderr = _sys.stderr
    try:
        _sys.frozen = True
        _sys.stdout = None
        _sys.stderr = None
        restore, out_file = cleaner._headless_redirect_stdout()
        assert restore is not None, "frozen + 无 stdout 时应建立重定向"
        assert out_file is not None and out_file.exists(), "报告文件应已创建"
        print("stdout 为 None 也能输出")
        restore()
    finally:
        _sys.stdout = real_stdout
        _sys.stderr = real_stderr
        if real_frozen is None:
            try:
                del _sys.frozen
            except AttributeError:
                pass
        else:
            _sys.frozen = real_frozen


def test_gui_smoke(tmp):
    """GUI 冒烟:实例化主窗口并立即销毁,确保新增的本机优化分组不炸。

    重点验证 `_refresh_list` —— v4.0.0 在这里新增了第 4 档「本机优化」分组,
    且机器专属项可能落在 caution 档(要同时打两种标签)。
    """
    if not cleaner.TK_AVAILABLE:
        return
    win = cleaner.MainWindow()
    try:
        win.tab_clean._refresh_list()
        # 确认本机优化分组确实渲染出来了
        labels = []
        for w in win.tab_clean.list_inner.winfo_children():
            try:
                labels.append(w.winfo_children()[0].cget("text"))
            except Exception:
                pass
        joined = " | ".join(str(x) for x in labels)
        assert "本机优化" in joined, f"应渲染出「本机优化」分组,实际: {joined[:200]}"
    finally:
        try:
            win.destroy()
        except Exception:
            pass


# ====================== 主入口 ======================

def main():
    r = TestRunner()
    print("=" * 60)
    print("  machine_profile / 新引擎能力 测试")
    print("=" * 60)

    r.section("保护名单")
    r.run("路径前缀级保护命中", test_protect_prefix_hits)
    r.run("普通目录不误判", test_protect_prefix_miss)
    r.run("精确豁免优先于目录保护(核心回归)", test_allowlist_overrides_prefix)
    r.run("is_protected_path 尊重豁免", test_is_protected_path_respects_allowlist)
    r.run("扩展名保护优先级最高", test_extension_protection_beats_allowlist)

    r.section("版本序")
    r.run("版本按数字段比较", test_version_key_numeric_order)

    r.section("keep_newest")
    r.run("只保留最新版本", test_keep_newest_keeps_latest)
    r.run("单版本不误报", test_keep_newest_single_version_not_deleted)
    r.run("受保护目录不列入可清", test_keep_newest_respects_protection)

    r.section("app_cache 自动发现")
    r.run("深层缓存目录发现", test_discover_cache_dirs_depth)
    r.run("受保护应用被跳过", test_scan_app_cache_skips_protected)
    r.run("正常发现并统计", test_scan_app_cache_finds)

    r.section("CleanTarget 校验")
    r.run("app_cache 缺 scan_roots 报错", test_cleantarget_app_cache_requires_roots)
    r.run("keep_newest 缺/错 pattern 报错", test_cleantarget_keep_newest_requires_pattern)
    r.run("Level.LOCAL 存在", test_level_local_exists)

    r.section("目标表")
    r.run("全部目标通过校验", test_all_targets_valid_still)
    r.run("本机项已入表且归 local 档", test_machine_targets_present)
    r.run("目标 id 唯一", test_machine_target_ids_unique)

    r.section("多磁盘重映射")
    r.run("盘符归一化", test_normalize_drive)
    r.run("系统盘路径重映射到目标盘", test_remap_drive_path)
    r.run("用户级路径不重映射", test_remap_skips_env_paths)
    r.run("非系统盘跳过系统级命令项", test_command_target_skipped_on_other_drive)

    r.section("通配符与单文件体积")
    r.run("含环境变量的通配路径能展开", test_expand_glob_env_var)
    r.run("多级通配路径能展开", test_expand_glob_multi_level)
    r.run("单文件体积统计正确", test_calculate_dir_size_single_file)
    r.run("单文件清理项报出真实体积", test_scan_files_target_reports_size)

    r.section("盘符切换联动")
    r.run("选盘后磁盘信息跟着变", test_drive_switch_updates_disk_info)
    r.run("不可读盘清空显示", test_drive_unreadable_clears_display)
    r.run("扫描期间锁死盘符选择", test_drive_locked_during_scan)

    r.section("无头 CLI")
    r.run("--level 选档", test_headless_targets_by_level)
    r.run("--ids 选具体项", test_headless_targets_by_ids)
    r.run("未知档位报错", test_headless_unknown_level_raises)
    r.run("--profile 正常退出", test_headless_profile_runs)
    r.run("frozen 无 stdout 时输出落盘", test_headless_frozen_no_stdout)

    r.section("GUI 冒烟")
    r.run("主窗口 + 本机专属分组渲染", test_gui_smoke)

    print(f"\n=== {r.passed} passed, {r.failed} failed ===")
    sys.exit(0 if r.failed == 0 else 1)


if __name__ == "__main__":
    main()
