"""P0 缺陷修复的回归测试(第 1 批:统一删除入口 / %ROAMING% 展开 / 回收站等待死锁)

用法: py tests/test_p0_fixes.py

覆盖三处 P0:

1. **统一删除入口** —— 界面承诺「删除默认移入回收站,可恢复」,
   引擎却用 unlink()/rmtree() 永久删除。现在所有删除都走
   cleaner.delete_path / delete_paths:默认回收站,永久删除只在设置里显式开启,
   保护名单在入口内强制校验,调用方绕不过去。

2. **%ROAMING% 未定义** —— 7 条保护前缀 + 6 个本机清理项静默失效。
   修法:别名映射到 %APPDATA%;变量解析失败时保护判定 fail-closed。

3. **「同时清空回收站」死锁** —— 先 after(0, ...) 再建 Event,
   特定时序下后台线程永久 wait。修法:先建 Event 再调度,等待带超时。

所有测试都在临时目录里隔离,绝不碰真实系统目录;
回收站(SHFileOperationW)API 在非 Windows 上不可用,测试用替身函数验证调用路径。
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import cleaner
import machine_profile as mp

PASS = 0
FAIL = 0
ERRORS = []


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        ERRORS.append(f"{name}: {detail}")
        print(f"  FAIL  {name}: {detail}")


def section(title):
    print(f"\n--- {title} ---")


# ====================== 替身与上下文 ======================

class _Restore:
    """临时替换模块属性,退出时还原。"""

    def __init__(self, obj, **attrs):
        self.obj = obj
        self.attrs = attrs
        self.saved = {}

    def __enter__(self):
        for name, value in self.attrs.items():
            self.saved[name] = getattr(self.obj, name)
            setattr(self.obj, name, value)
        return self

    def __exit__(self, *exc):
        for name, value in self.saved.items():
            setattr(self.obj, name, value)
        return False


def _permanent_mode():
    """临时把删除策略切成永久删除。"""
    return _Restore(cleaner, _DELETE_MODE=cleaner.DELETE_MODE_PERMANENT,
                    _DELETE_MODE_LOADED=True)


def _fake_trash(records, ok=True):
    """回收站替身:记录被移入回收站的路径,不真正删除文件。"""

    def _mover(path):
        records.append(str(path))
        return ok

    return _mover


def _same_path(a: str, b: str) -> bool:
    """跨平台比较路径(Linux 上 os.path.normpath 不把 \\ 当分隔符)。"""
    return a.replace("\\", "/").rstrip("/") == b.replace("\\", "/").rstrip("/")


def _write(path: Path, size: int = 16) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    return path


# ====================== 1. 统一删除入口 ======================

def test_default_mode_is_trash(tmp: Path):
    """默认策略必须是回收站;trash_supported 由平台决定。"""
    check("默认删除策略是 trash",
          cleaner.load_delete_mode_pref() == cleaner.DELETE_MODE_TRASH,
          f"实际: {cleaner.load_delete_mode_pref()}")
    check("trash_supported 只在 Windows 为真",
          cleaner.trash_supported() == (sys.platform == "win32"))


def test_set_delete_mode_persists(tmp: Path):
    """set_delete_mode 落盘,且不会被默认值覆盖。"""
    cfg = tmp / "config.json"
    with _Restore(cleaner, _config_file=lambda: cfg):
        cleaner.set_delete_mode(cleaner.DELETE_MODE_PERMANENT)
        check("永久删除已落盘",
              cleaner.load_delete_mode_pref() == cleaner.DELETE_MODE_PERMANENT)
        check("配置文件写入 delete_mode", cfg.exists()
              and "permanent" in cfg.read_text(encoding="utf-8"))
        cleaner.set_delete_mode(cleaner.DELETE_MODE_TRASH)
        check("可以切回回收站",
              cleaner.load_delete_mode_pref() == cleaner.DELETE_MODE_TRASH)
        cleaner.set_delete_mode(cleaner.DELETE_MODE_TRASH)
    with _Restore(cleaner, _config_file=lambda: tmp / "bad.json"):
        try:
            cleaner.set_delete_mode("shred")
            check("非法策略被拒绝", False, "应当抛 ValueError")
        except ValueError:
            check("非法策略被拒绝", True)


def test_default_delete_goes_to_trash(tmp: Path):
    """默认(回收站)模式下,删除入口调用回收站 API,而不是 unlink。"""
    f = _write(tmp / "cache" / "a.bin")
    records = []
    with _Restore(cleaner, trash_supported=lambda: True,
                  move_to_recycle_bin=_fake_trash(records)):
        res = cleaner.delete_path(f)
    check("走回收站而非永久删除", records == [str(f)], f"records={records}")
    check("返回 mode=trash", res["mode"] == "trash", f"实际: {res['mode']}")
    check("返回 ok=True", res["ok"] is True, f"实际: {res}")
    check("文件仍在(回收站替身不删文件)", f.exists())


def test_permanent_delete_only_when_enabled(tmp: Path):
    """显式永久删除:文件与目录都被删掉,且不调用回收站。"""
    f = _write(tmp / "cache" / "b.bin", 64)
    d = tmp / "cache2"
    _write(d / "x" / "y.bin", 32)
    records = []
    with _Restore(cleaner, trash_supported=lambda: True,
                  move_to_recycle_bin=_fake_trash(records)), _permanent_mode():
        rf = cleaner.delete_path(f)
        rd = cleaner.delete_path(d)
    check("永久模式不碰回收站", records == [], f"records={records}")
    check("文件被永久删除", rf["ok"] and not f.exists(), f"实际: {rf}")
    check("目录被永久删除", rd["ok"] and not d.exists(), f"实际: {rd}")
    check("统计释放字节数", rf["freed"] == 64 and rd["freed"] == 32,
          f"实际: {rf['freed']}/{rd['freed']}")


def test_protected_prefix_blocked(tmp: Path):
    """受保护前缀下的文件:入口必须在两种模式下都拒绝。"""
    guard = tmp / "WPSDrive"
    target = _write(guard / "企微文档" / "合同.docx")
    orig = mp.PROTECT_PREFIXES
    try:
        mp.PROTECT_PREFIXES = list(orig) + [str(guard)]
        records = []
        with _Restore(cleaner, trash_supported=lambda: True,
                      move_to_recycle_bin=_fake_trash(records)):
            res_trash = cleaner.delete_path(target)
        with _permanent_mode():
            res_perm = cleaner.delete_path(target)
        check("受保护路径在回收站模式下被拒绝",
              res_trash["ok"] is False and res_trash["reason"] == "本机保护前缀",
              f"实际: {res_trash}")
        check("受保护路径不会被送进回收站", records == [], f"records={records}")
        check("受保护路径在永久模式下也被拒绝",
              res_perm["ok"] is False and res_perm["reason"] == "本机保护前缀",
              f"实际: {res_perm}")
        check("受保护文件仍在", target.exists())
    finally:
        mp.PROTECT_PREFIXES = orig


def test_protected_name_and_whitelist_blocked(tmp: Path):
    """系统保护文件名与扩展名白名单同样在入口内拦截。"""
    desktop_ini = _write(tmp / "cache" / "desktop.ini")
    env_file = _write(tmp / "cache" / ".env")
    with _permanent_mode():
        r1 = cleaner.delete_path(desktop_ini)
        r2 = cleaner.delete_path(env_file)
    check("desktop.ini 被拒绝", r1["ok"] is False
          and r1["reason"] == "系统保护文件名", f"实际: {r1}")
    check(".env 被白名单拒绝", r2["ok"] is False
          and r2["reason"] == "白名单", f"实际: {r2}")
    check("两个文件都还在", desktop_ini.exists() and env_file.exists())


def test_permanent_dir_skips_protected_child(tmp: Path):
    """永久删除目录时,目录内的受保护子项要留下来。"""
    root = tmp / "cache3"
    keep = _write(root / "sub" / ".env", 8)
    junk = _write(root / "sub" / "blob.bin", 16)
    with _permanent_mode():
        res = cleaner.delete_path(root)
    check("普通文件被删掉", not junk.exists())
    check("白名单文件被保留", keep.exists())
    check("skipped 计数到子项", res["skipped"] >= 1, f"实际: {res}")


def test_delete_paths_batch(tmp: Path):
    """批量入口:受保护项跳过,其余走回收站。"""
    ok1 = _write(tmp / "cache" / "1.bin")
    ok2 = _write(tmp / "cache" / "2.bin")
    guard = tmp / "Keep"
    guarded = _write(guard / "3.bin")
    orig = mp.PROTECT_PREFIXES
    try:
        mp.PROTECT_PREFIXES = list(orig) + [str(guard)]
        records = []
        with _Restore(cleaner, trash_supported=lambda: True,
                      move_to_recycle_bin_batch=lambda paths: (
                          len(paths), [])):
            stats = cleaner.delete_paths([ok1, ok2, guarded])
        check("批量 ok=2", stats["ok"] == 2, f"实际: {stats}")
        check("批量 skipped=1", stats["skipped"] == 1, f"实际: {stats}")
        check("失败数为 0", stats["errors"] == 0, f"实际: {stats}")
    finally:
        mp.PROTECT_PREFIXES = orig


def test_trash_unavailable_falls_back(tmp: Path):
    """非 Windows(无回收站)时降级为永久删除,并在结果里如实标注。"""
    f = _write(tmp / "cache" / "c.bin", 8)
    with _Restore(cleaner, trash_supported=lambda: False):
        res = cleaner.delete_path(f)
    check("平台无回收站时降级为 permanent",
          res["mode"] == cleaner.DELETE_MODE_PERMANENT, f"实际: {res}")
    check("降级后文件被删除", res["ok"] and not f.exists())


def test_engine_clean_paths_uses_entry(tmp: Path):
    """垃圾清理(clean_paths)必须经过统一入口。"""
    f = _write(tmp / "cache" / "d.bin", 12)
    guard = tmp / "Protected"
    guarded = _write(guard / "e.bin", 12)
    orig = mp.PROTECT_PREFIXES
    try:
        mp.PROTECT_PREFIXES = list(orig) + [str(guard)]
        engine = cleaner.Cleaner(log_callback=lambda *a, **k: None)
        records = []
        with _Restore(cleaner, trash_supported=lambda: True,
                      move_to_recycle_bin=_fake_trash(records)):
            stats = engine.clean_paths([str(f), str(guarded)])
        check("清理走回收站", records == [str(f)], f"records={records}")
        check("受保护项计为 skipped", stats["skipped"] == 1, f"实际: {stats}")
        check("普通项计为 removed", stats["removed"] == 1, f"实际: {stats}")
    finally:
        mp.PROTECT_PREFIXES = orig


def test_file_sync_default_uses_entry(tmp: Path):
    """file_sync 没有注入回调时,也必须走统一入口(默认回收站)。"""
    from file_sync import SyncEngine

    f = _write(tmp / "sync" / "f.bin")
    records = []
    with _Restore(cleaner, trash_supported=lambda: True,
                  move_to_recycle_bin=_fake_trash(records)):
        ok = SyncEngine()._delete_path(str(f), False)
    check("file_sync 默认删除走回收站", records == [str(f)], f"records={records}")
    check("file_sync 返回成功", ok is True)


def test_ui_pages_use_entry(tmp: Path):
    """界面层不能再直接调 move_to_recycle_bin,必须用统一入口。"""
    root = Path(__file__).parent.parent / "ui" / "pages"
    pairs = {
        "find_same.py": ("delete_paths", "move_to_recycle_bin("),
        "folder_sync.py": ("delete_path", "move_to_recycle_bin("),
        "settings.py": ("set_delete_mode", "优先移入回收站"),
        "overview.py": ("get_delete_mode", "删除默认移入回收站，可恢复。"),
    }
    for name, (must_have, must_not) in pairs.items():
        source = (root / name).read_text(encoding="utf-8")
        check(f"{name} 使用统一入口({must_have})", must_have in source)
        check(f"{name} 不再直连旧 API / 旧文案", must_not not in source,
              f"仍存在: {must_not}")


# ====================== 2. %ROAMING% 变量展开 ======================

def _fake_windows_env(tmp: Path) -> dict:
    """造一套 Windows 风格环境变量(APPDATA 才是 ROAMING 的真实变量)。"""
    roaming = tmp / "AppData" / "Roaming"
    local = tmp / "AppData" / "Local"
    profile = tmp / "User"
    for d in (roaming, local, profile):
        d.mkdir(parents=True, exist_ok=True)
    return {
        "APPDATA": str(roaming),
        "LOCALAPPDATA": str(local),
        "USERPROFILE": str(profile),
    }


def test_roaming_alias_expands(tmp: Path):
    """%ROAMING% 必须展开成 APPDATA 指向的真实目录。"""
    env = _fake_windows_env(tmp)
    saved = {k: os.environ.get(k) for k in env}
    try:
        os.environ.update(env)
        expanded = mp.expand(r"%ROAMING%\Tencent\xwechat\db_storage")
        expected = os.path.normpath(os.path.join(env["APPDATA"],
                                                 "Tencent", "xwechat", "db_storage"))
        check("%ROAMING% 展开正确", _same_path(expanded, expected),
              f"{expanded} != {expected}")
        check("展开后没有残留变量", not mp.has_unresolved_vars(expanded))
        check("保护判定命中微信聊天记录目录",
              mp.is_protected(os.path.join(env["APPDATA"], "Tencent",
                                           "xwechat", "db_storage", "msg.db")))
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_all_protect_prefixes_resolve(tmp: Path):
    """24 条保护前缀必须全部能展开成绝对路径(不再静默失效)。"""
    env = _fake_windows_env(tmp)
    saved = {k: os.environ.get(k) for k in env}
    try:
        os.environ.update(env)
        bad = [p for p in mp.PROTECT_PREFIXES if mp.has_unresolved_vars(mp.expand(p))]
        check("所有保护前缀都能展开", bad == [], f"未解析: {bad}")
        roaming = [p for p in mp.PROTECT_PREFIXES if "%ROAMING%" in p]
        check("含 %ROAMING% 的前缀数量为 7", len(roaming) == 7,
              f"实际: {len(roaming)}")
        wrong = [p for p in roaming
                 if not mp.expand(p).lower().startswith(env["APPDATA"].lower())]
        check("%ROAMING% 前缀都会落到 APPDATA 下", wrong == [], f"异常: {wrong}")
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_all_machine_targets_resolve(tmp: Path):
    """25 个本机清理项的路径必须全部能展开(6 个 %ROAMING% 项不再永不命中)。"""
    env = _fake_windows_env(tmp)
    saved = {k: os.environ.get(k) for k in env}
    try:
        os.environ.update(env)
        bad = []
        for spec in mp.MACHINE_TARGETS:
            for key in ("paths", "roots", "scan_roots"):
                for raw in spec.get(key) or []:
                    if mp.has_unresolved_vars(mp.expand(raw)):
                        bad.append((spec["id"], raw))
        check("所有本机清理项路径都能展开", bad == [], f"未解析: {bad}")
        roaming_targets = [s["id"] for s in mp.MACHINE_TARGETS
                           if any("%ROAMING%" in p
                                  for k in ("paths", "roots", "scan_roots")
                                  for p in (s.get(k) or []))]
        check("含 %ROAMING% 的本机项数量为 6", len(roaming_targets) == 6,
              f"实际: {len(roaming_targets)}")
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_unresolved_vars_fail_closed(tmp: Path):
    """变量解析不出来时:宁可保护,也不误删。"""
    env_keys = ("APPDATA", "LOCALAPPDATA", "USERPROFILE")
    saved = {k: os.environ.get(k) for k in env_keys}
    try:
        for k in env_keys:
            os.environ.pop(k, None)
        check("存在未解析前缀", len(mp.unresolved_prefixes()) > 0)
        check("未解析变量原样保留", mp.has_unresolved_vars(
            mp.expand(r"%ROAMING%\kingsoft\office6")))
        check("fail-closed:未知根下的同名路径按受保护处理",
              mp.is_protected(r"D:\Somewhere\kingsoft\office6\backup.dat"))
        check("fail-closed 不误伤无关路径",
              not mp.is_protected(r"D:\Somewhere\other\backup.dat"))
        check("精确豁免仍然优先", mp.is_protected(
            r"D:\Somewhere\kingsoft\office6") and not mp.is_allowlisted(
            r"D:\Somewhere\kingsoft\office6"))
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_engine_expand_path_uses_alias(tmp: Path):
    """引擎的 expand_path 也要能展开 %ROAMING%(清理项才会真正命中)。"""
    env = _fake_windows_env(tmp)
    saved = {k: os.environ.get(k) for k in env}
    try:
        os.environ.update(env)
        got = str(cleaner.expand_path(r"%ROAMING%\kingsoft\office6"))
        expected = os.path.normpath(os.path.join(env["APPDATA"], "kingsoft", "office6"))
        check("expand_path 展开 %ROAMING%", _same_path(got, expected),
              f"{got} != {expected}")
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


# ====================== 3. 回收站确认等待(死锁) ======================

class _FakeParent:
    """只记录/执行 after 回调的假父窗口。"""

    def __init__(self, run_immediately=False):
        self.calls = []
        self.run_immediately = run_immediately

    def after(self, delay, cb, *args):
        self.calls.append(cb)
        if self.run_immediately:
            cb(*args)
        return "after#1"


class _FakeVar:
    def __init__(self, value):
        self._value = value

    def get(self):
        return self._value


class _FakeCleaner:
    def __init__(self, result):
        self.result = result

    def clean_all(self, selected):
        return dict(self.result)


def _make_tab(parent, logs, done_calls):
    tab = object.__new__(cleaner.CleanerTab)
    tab.parent = parent
    tab.log = lambda msg, *a, **k: logs.append(msg)
    tab._selected_drive = lambda: "C"
    tab.empty_recycle_var = _FakeVar(1)
    tab._clean_done = lambda: done_calls.append(True)
    return tab


def test_request_recycle_empty_event_race(tmp: Path):
    """Event 必须在 after(0, ...) 之前创建 —— 否则早期实现会永久阻塞。"""
    # run_immediately=True 模拟「主线程抢在 after() 返回前就执行完回调」的时序,
    # 这正是旧实现永久阻塞的触发条件。
    parent = _FakeParent(run_immediately=True)
    tab = _make_tab(parent, [], [])
    seen = {}

    def _confirm(_size):
        seen["event_ready"] = getattr(tab, "_rb_event", None) is not None
        tab._rb_success = True
        if seen["event_ready"]:
            tab._rb_event.set()

    tab._confirm_and_empty_recycle = _confirm
    with _Restore(cleaner, _RB_CONFIRM_TIMEOUT=0.5):
        result = {}

        def _run():
            result["ok"] = tab._request_recycle_empty(0)

        worker = threading.Thread(target=_run, daemon=True)
        worker.start()
        worker.join(3.0)
    check("确认回调执行时事件对象已存在", seen.get("event_ready") is True)
    check("等待没有被永久阻塞", not worker.is_alive())
    check("确认成功时返回 True", result.get("ok") is True, f"实际: {result}")


def test_request_recycle_empty_timeout(tmp: Path):
    """主线程一直不执行回调时,后台等待必须超时返回,不能永久 wait。"""
    parent = _FakeParent(run_immediately=False)
    tab = _make_tab(parent, [], [])
    with _Restore(cleaner, _RB_CONFIRM_TIMEOUT=0.2):
        started = time.time()
        ok = tab._request_recycle_empty(0)
        elapsed = time.time() - started
    check("超时后返回 False", ok is False)
    check("超时时间生效(<2s)", elapsed < 2.0, f"实际: {elapsed:.2f}s")


def test_clean_worker_always_schedules_done(tmp: Path):
    """即使确认弹窗没回来,finally 里的 _clean_done 也必须被调度。"""
    parent = _FakeParent(run_immediately=False)
    logs, done_calls = [], []
    tab = _make_tab(parent, logs, done_calls)
    tab.cleaner = _FakeCleaner({"freed": 100, "removed": 2,
                               "errors": 0, "skipped": 0})
    with _Restore(cleaner, _RB_CONFIRM_TIMEOUT=0.2):
        started = time.time()
        tab._clean_worker(["target"])
        elapsed = time.time() - started
    check("_clean_worker 在超时后返回", elapsed < 2.0, f"实际: {elapsed:.2f}s")
    check("_clean_done 已被调度",
          any(cb == tab._clean_done for cb in parent.calls), f"实际: {parent.calls}")
    check("日志提示回收站未清空",
          any("未清空" in msg for msg in logs), f"logs={logs}")


def test_clean_worker_confirmed_path(tmp: Path):
    """确认成功时:_clean_done 仍被调度,且日志写明已清空。"""
    parent = _FakeParent(run_immediately=True)
    logs, done_calls = [], []
    tab = _make_tab(parent, logs, done_calls)
    tab.cleaner = _FakeCleaner({"freed": 10, "removed": 1,
                               "errors": 0, "skipped": 0})
    tab._confirm_and_empty_recycle = lambda _size: (
        setattr(tab, "_rb_success", True), tab._rb_event.set())
    with _Restore(cleaner, _RB_CONFIRM_TIMEOUT=1.0):
        tab._clean_worker(["target"])
    check("确认成功时也调度 _clean_done", len(done_calls) == 1)
    check("日志写明回收站已清空",
          any("回收站已清空" in msg for msg in logs), f"logs={logs}")


# ====================== 主流程 ======================

def main():
    print("=" * 64)
    print("  P0 修复回归测试(统一删除入口 / 变量展开 / 回收站死锁)")
    print("=" * 64)

    section("1. 统一删除入口")
    test_default_mode_is_trash(Path(tempfile.mkdtemp(prefix="p0_")))
    test_set_delete_mode_persists(Path(tempfile.mkdtemp(prefix="p0_")))
    test_default_delete_goes_to_trash(Path(tempfile.mkdtemp(prefix="p0_")))
    test_permanent_delete_only_when_enabled(Path(tempfile.mkdtemp(prefix="p0_")))
    test_protected_prefix_blocked(Path(tempfile.mkdtemp(prefix="p0_")))
    test_protected_name_and_whitelist_blocked(Path(tempfile.mkdtemp(prefix="p0_")))
    test_permanent_dir_skips_protected_child(Path(tempfile.mkdtemp(prefix="p0_")))
    test_delete_paths_batch(Path(tempfile.mkdtemp(prefix="p0_")))
    test_trash_unavailable_falls_back(Path(tempfile.mkdtemp(prefix="p0_")))
    test_engine_clean_paths_uses_entry(Path(tempfile.mkdtemp(prefix="p0_")))
    test_file_sync_default_uses_entry(Path(tempfile.mkdtemp(prefix="p0_")))
    test_ui_pages_use_entry(Path(tempfile.mkdtemp(prefix="p0_")))

    section("2. %ROAMING% 变量展开与 fail-closed")
    test_roaming_alias_expands(Path(tempfile.mkdtemp(prefix="p0_")))
    test_all_protect_prefixes_resolve(Path(tempfile.mkdtemp(prefix="p0_")))
    test_all_machine_targets_resolve(Path(tempfile.mkdtemp(prefix="p0_")))
    test_unresolved_vars_fail_closed(Path(tempfile.mkdtemp(prefix="p0_")))
    test_engine_expand_path_uses_alias(Path(tempfile.mkdtemp(prefix="p0_")))

    section("3. 回收站确认等待")
    test_request_recycle_empty_event_race(Path(tempfile.mkdtemp(prefix="p0_")))
    test_request_recycle_empty_timeout(Path(tempfile.mkdtemp(prefix="p0_")))
    test_clean_worker_always_schedules_done(Path(tempfile.mkdtemp(prefix="p0_")))
    test_clean_worker_confirmed_path(Path(tempfile.mkdtemp(prefix="p0_")))

    # 清理临时目录
    for d in list(Path(tempfile.gettempdir()).glob("p0_*")):
        shutil.rmtree(d, ignore_errors=True)

    print("\n" + "=" * 64)
    print(f"通过: {PASS}    失败: {FAIL}")
    if ERRORS:
        print("\n失败详情:")
        for err in ERRORS:
            print(f"  - {err}")
    print("=" * 64)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
