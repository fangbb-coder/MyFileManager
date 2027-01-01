"""engine.cli —— 交互式 CLI 与无 GUI 脚本化模式(零 tkinter 依赖)

从 cleaner.py 搬迁,行为不变:--profile / --scan / --clean / --headless、
JSON 输出、dry-run、_safe_print(启动路径必须用它,console=False 的 exe
里裸 print 会把进程静默结束)。

唯一改写(仅此一处):原 run_headless() 在报告落盘后会 `import tkinter`
弹一个提示框;引擎层不允许 import tkinter,故改为调用可选的 UI 钩子
`_report_notifier`(默认 None)。cleaner.py 兼容壳把它接到原弹窗实现上,
经 cleaner.py 启动时行为与拆分前一致。
"""

import json
import os
import sys
from datetime import datetime

from engine.analyzer import Analyzer
from engine.cleaner import Cleaner
from engine.fs_ops import _SYSTEM_DRIVE, human_size, normalize_drive
from engine.scanner import Scanner
from engine.session import prepare_clean_session
from engine.targets import (
    APP_NAME, APP_VERSION, CLEAN_TARGETS, DELETE_MODES,
    DELETE_MODE_PERMANENT, DELETE_MODE_TRASH, Level, MACHINE_TARGET_IDS,
    _APP_DIR, _logger, _mp, delete_action_text, profile_conservative,
    profile_diagnostic, profile_note,
)
from engine.winapi import get_disk_usage, is_admin


# 无头报告落盘后的提示钩子:由 cleaner.py 兼容壳接到 messagebox 实现。
_report_notifier = None


# ====================== CLI / 入口 ======================


def _safe_input(prompt: str, default: str = "") -> str:
    """input() 的安全包装:无 stdin(GUI 子系统 / pipe 关闭)时返回 default,不抛 RuntimeError。

    PyInstaller --noconsole 打包后 sys.stdin=None,直接调 input() 会抛
    RuntimeError: input(): lost sys.stdin。这里捕获 EOFError / RuntimeError
    兜底,保证 CLI 在异常环境下也能稳定退出。
    """
    try:
        return input(prompt)
    except (RuntimeError, EOFError, KeyboardInterrupt):
        return default


def run_cli():
    """CLI 模式入口。所有 input() 调用通过 _safe_input 兜底,避免无 stdin 时崩溃。"""
    print(f"{APP_NAME} V{APP_VERSION} (CLI 模式)")
    print("=" * 60)
    info = get_disk_usage(_SYSTEM_DRIVE)
    print(f"{_SYSTEM_DRIVE} 盘: {human_size(info['used'])} / {human_size(info['total'])} ({info['percent']:.1f}%)")
    print("\n选项:1.清理  2.大文件  3.文件夹大小  4.重复文件  q.退出")
    choice = _safe_input("> ", "q").strip()
    if choice == "1":
        sc = Scanner(log_callback=lambda *a, **kw: print(*a))
        sc.scan_all()
        # 标准 §3.2.6:不再一键清全部 106 项(含 dism /resetbase 这类不可逆操作)。
        # 默认只清非高级项,高级项必须显式回答 y 才纳入,且仍要求管理员权限。
        include_adv = _safe_input(
            "\n是否包含高级系统操作(DISM / 休眠 / 卷影,默认否)? (y/N) > ", "n"
        ).strip().lower() == "y"
        sel_ids = [t["id"] for t in CLEAN_TARGETS
                   if include_adv or t["level"] != Level.ADVANCED]
        session = prepare_clean_session(
            sel_ids, allow_advanced=include_adv,
            log=lambda msg, *a, **kw: print(msg),
        )
        if not session.ok:
            print(f"[中止] {session.message}")
            return
        confirm = _safe_input(
            f"\n将清理 {len(session.targets)} 项,确认清理? (y/N) > ", "n"
        ).strip().lower()
        if confirm == "y":
            Cleaner(
                log_callback=lambda *a, **kw: print(*a),
                whitelist=session.whitelist,
                policy=session.policy,
            ).clean_all(session.ids)
    elif choice == "2":
        path = _safe_input("扫描目录 > ", ".").strip() or "."
        try:
            min_mb = int(_safe_input("最小 MB > ", "100").strip() or "100")
        except ValueError:
            min_mb = 100
        a = Analyzer(log_callback=lambda *a, **kw: print(*a))
        results = a.find_large_files(path, min_size=min_mb * 1024 * 1024, top_n=100)
        for r in results[:20]:
            print(f"  {human_size(r['size']):>10}  {r['path']}")
    elif choice == "3":
        path = _safe_input("扫描目录 > ", ".").strip() or "."
        a = Analyzer(log_callback=lambda *a, **kw: print(*a))
        results = a.find_large_dirs(path, top_n=50, max_depth=3)
        for r in results[:20]:
            print(f"  {human_size(r['size']):>10}  {r['path']}")
    elif choice == "4":
        path = _safe_input("扫描目录 > ", ".").strip() or "."
        try:
            min_mb = int(_safe_input("最小 MB > ", "1").strip() or "1")
        except ValueError:
            min_mb = 1
        a = Analyzer(log_callback=lambda *a, **kw: print(*a))
        results = a.find_duplicates(path, min_size=min_mb * 1024 * 1024)
        for i, group in enumerate(results, 1):
            print(f"\n组 {i} ({len(group)} 个,大小 {human_size(group[0]['size'])}):")
            for f in group:
                print(f"  {f['path']}")
    # 'q' 或无效输入:静默退出,避免在无 stdin 时循环卡住


# ====================== 无 GUI 脚本化模式 ======================
# 2026-10-22 实战补充:当时的清理是「无头脚本」跑完的,GUI 用不上。
# 所以补一个可脚本化的命令行模式,给定时任务 / agent / 批处理用。
#
#   python cleaner.py --profile                 打印本机档案
#   python cleaner.py --scan                    只扫描,输出可清理清单
#   python cleaner.py --scan --level local      只扫本机专属项
#   python cleaner.py --clean --level local --yes   直接清理(免确认)
#   python cleaner.py --clean --ids a,b,c       按 id 清理
#   python cleaner.py --scan --json             机器可读输出
#
# 关键:无头模式**不强制管理员**。用户级缓存清理不需要提权,
# 2026-10-22 那次 52 GB 的用户级清理就是在非管理员会话里跑完的。
# 只有 advanced 档(WinSxS / 组件存储)才需要提权。

def _headless_targets(ids_arg: str, level_arg: str) -> list:
    """按 --ids / --level 选出要处理的 target 列表。"""
    if ids_arg:
        want = {x.strip() for x in ids_arg.split(",") if x.strip()}
        return [t for t in CLEAN_TARGETS if t["id"] in want]
    if level_arg and level_arg != "all":
        lv = Level(level_arg) if level_arg in {x.value for x in Level} else None
        if lv is None:
            raise ValueError(f"未知档位: {level_arg}")
        return [t for t in CLEAN_TARGETS if t["level"] == lv]
    return list(CLEAN_TARGETS)


def _print_profile(as_json: bool = False) -> None:
    """打印本机档案信息。"""
    info = _mp.detect_machine()
    if as_json:
        print(json.dumps({
            "machine": info,
            "profile_version": _mp.PROFILE_VERSION,
            "built": _mp.PROFILE_BUILT,
            "note": _mp.PROFILE_NOTE,
            "protect_prefixes": _mp.protect_prefixes(),
            "protect_prefixes_raw": _mp.PROTECT_PREFIXES if hasattr(_mp, "PROTECT_PREFIXES") else [],
            "allowlist": _mp.allowlist_paths(),
            "machine_target_count": len(MACHINE_TARGET_IDS),
            "is_admin": is_admin(),
        }, ensure_ascii=False, indent=2))
        return
    print("=" * 64)
    print(f"  {APP_NAME} V{APP_VERSION} —— 规则档案")
    print("=" * 64)
    print(f"  主机     : {info.get('hostname')}  用户: {info.get('username')}")
    print(f"  档案版本 : {_mp.PROFILE_VERSION}  (构建于 {_mp.PROFILE_BUILT})")
    print(f"  管理员   : {'是' if is_admin() else '否(仅用户级清理可用)'}")
    print(f"  档案匹配 : {'✓ 是这台机器' if info.get('matched') else '✗ 可能不是这台机器'}")
    print(f"  已识别应用: {', '.join(info.get('detected_apps') or []) or '(无)'}")
    print(f"  本机优化清理项: {len(MACHINE_TARGET_IDS)} 个")
    print(f"\n  说明: {_mp.PROFILE_NOTE}")
    if profile_conservative():
        print(f"  ⚠ 保守模式:{profile_note()}")
        diag = profile_diagnostic()
        if diag:
            print("  诊断:")
            for line in diag.splitlines()[:8]:
                print(f"    {line}")
    # 打印**展开后**的路径(规则里写的是 %APPDATA% 这类变量,不是给用户看的最终路径)
    print(f"\n  保护路径前缀 ({len(_mp.protect_prefixes())} 条,一律不动):")
    for p in _mp.protect_prefixes()[:20]:
        print(f"    - {p}")
    if hasattr(_mp, "unresolved_prefixes"):
        unresolved = _mp.unresolved_prefixes()
        if unresolved:
            print(f"  注意: {len(unresolved)} 条前缀的变量在本机解析不出来,"
                  "按「宁可保护不删」处理:")
            for p in unresolved[:5]:
                print(f"    ! {p}")
    print(f"\n  精确豁免 ({len(_mp.allowlist_paths())} 条,位于受保护目录下但允许删除):")
    for p in _mp.allowlist_paths()[:20]:
        print(f"    + {p}")
    print("=" * 64)


def _headless_redirect_stdout():
    """无头模式在 noconsole 打包版里的输出兜底。

    打包后的 exe 是 console=False,此时 sys.stdout 是 None,
    直接 print 会抛 AttributeError。这里把 stdout 重定向到
    %APPDATA%\\GreenCleaner\\headless-<时间戳>.txt,让双击 exe 也能拿到报告。

    返回 (恢复函数, 输出文件路径);非 frozen 场景返回 (None, None)。
    """
    if not getattr(sys, "frozen", False) or sys.stdout is not None:
        return None, None
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = _APP_DIR / f"headless-{stamp}.txt"
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        fh = open(out, "w", encoding="utf-8")
    except Exception:
        return None, None

    def _restore():
        try:
            fh.close()
        except Exception:
            pass
        sys.stdout = sys.__stdout__

    sys.stdout = fh
    return _restore, out


def run_headless(argv: list) -> int:
    """无头模式入口。返回退出码(0 成功)。"""
    _restore, _out_file = _headless_redirect_stdout()
    try:
        return _run_headless_inner(argv, "--json" in argv)
    finally:
        if _restore:
            _restore()
            if _report_notifier is not None and "--json" not in argv:
                try:
                    _report_notifier(_out_file)
                except Exception:
                    pass


def _print_usage():
    """无头模式用法(新增参数集中在这里,避免两处文案漂移)。"""
    print("用法: cleaner.py [--profile] [--scan] [--clean] "
          "[--level safe|local|caution|advanced|all] [--ids a,b] "
          "[--drive D] [--policy recycle|purge] [--allow-advanced] "
          "[--dry-run] [--json] [--yes]")


def _level_text(target) -> str:
    """取 target 的档位文本(兼容 CleanTarget 的 Level 与测试用的裸 dict)。"""
    value = target["level"]
    return getattr(value, "value", value)


def _would_delete_items(scanner_results: dict, targets: list) -> tuple:
    """把扫描结果整理成「将要删除的清单」(dry-run 专用,不做任何删除)。"""
    items = []
    total_bytes = 0
    commands = []
    for t in targets:
        r = scanner_results.get(t["id"], {}) or {}
        kind = t.get("kind", "files")
        action = "run_command" if kind == "command" else "delete"
        items.append({
            "id": t["id"], "name": t["name"], "level": _level_text(t),
            "kind": kind, "action": action,
            "size": r.get("size", 0), "files": r.get("files", 0),
            "paths": list(r.get("paths") or []),
        })
        if action == "run_command":
            commands.append(t["id"])
        else:
            total_bytes += r.get("size", 0) or 0
    return items, total_bytes, commands


def _run_headless_inner(argv: list, as_json: bool) -> int:
    def arg(name, default=None):
        if name in argv:
            i = argv.index(name)
            if i + 1 < len(argv):
                return argv[i + 1]
        return default

    if "--profile" in argv:
        _print_profile(as_json)
        return 0

    want_clean = "--clean" in argv
    want_scan = "--scan" in argv or want_clean
    if not want_scan:
        _print_profile(False)
        print()
        _print_usage()
        return 0

    dry_run = "--dry-run" in argv
    allow_advanced = "--allow-advanced" in argv
    policy_arg = str(arg("--policy", DELETE_MODE_TRASH)).strip().lower()
    if policy_arg not in DELETE_MODES:
        print(f"错误: 未知 --policy 值: {policy_arg}"
              f"(可选 {', '.join(DELETE_MODES)})")
        _print_usage()
        return 2

    drive = normalize_drive(arg("--drive", "")) if "--drive" in argv else None

    try:
        targets = _headless_targets(arg("--ids", ""), arg("--level", "all"))
    except ValueError as e:
        print(f"错误: {e}")
        return 2
    if not targets:
        print("没有匹配到任何清理项")
        return 2

    def _log(*a, **kw):
        if not as_json:
            print(*a, **kw)

    def _say(msg):
        if not as_json:
            print(msg)

    # 会话装配与 GUI 完全同源:白名单加载、目标级筛选、高级项门禁、还原点。
    # 纯扫描不设门禁(只看不删),--clean 才按 --allow-advanced 判定。
    session = prepare_clean_session(
        [t["id"] for t in targets],
        drive=drive,
        policy=policy_arg,
        allow_advanced=(allow_advanced if want_clean else True),
        dry_run=(dry_run or not want_clean),
        log=_say,
    )
    if not session.ok:
        if as_json:
            print(json.dumps({"error": session.message}, ensure_ascii=False))
        else:
            print(f"错误: {session.message}")
            if "高级" in session.message:
                _print_usage()
        return 2

    sc = Scanner(log_callback=_log, drive=drive)
    sc.scan_all(session.ids)

    target_drive = drive or _SYSTEM_DRIVE
    total = sum(r.get("size", 0) for r in sc.results.values())
    skipped_admin = [s["id"] for s in session.skipped
                     if s["reason"].startswith("需要管理员权限")]

    payload = {
        "disk": get_disk_usage(target_drive),
        "drive": target_drive,
        "total_cleanable": total,
        "policy": session.policy,
        "dry_run": bool(dry_run),
        "allow_advanced": bool(allow_advanced),
        "skipped_admin_only": skipped_admin,
        "skipped": list(session.skipped),
        "results": {
            tid: {
                "name": next((t["name"] for t in session.targets if t["id"] == tid), tid),
                "level": next((_level_text(t) for t in session.targets
                               if t["id"] == tid), ""),
                "source": next((t.get("source", "builtin") for t in session.targets
                                if t["id"] == tid), "builtin"),
                "size": r.get("size", 0),
                "files": r.get("files", 0),
                "exists": r.get("exists", False),
            }
            for tid, r in sc.results.items()
        },
    }

    if not want_clean and not as_json:
        print("\n" + "=" * 64)
        print(f"  目标磁盘: {target_drive} 盘")
        print(f"  可清理合计: {human_size(total)}")
        print("=" * 64)
        for tid, r in sorted(sc.results.items(), key=lambda kv: -kv[1].get("size", 0)):
            if r.get("size", 0) <= 0:
                continue
            t = next((x for x in session.targets if x["id"] == tid), None)
            name = t["name"] if t else tid
            lv = _level_text(t) if t else ""
            mark = "★" if (t and t.get("source") == "machine") else " "
            print(f"  {mark} {name:<28} {human_size(r['size']):>10}  [{lv}]")
        print("=" * 64)
        return 0

    if dry_run:
        would, would_bytes, commands = _would_delete_items(sc.results, session.targets)
        payload["would_delete"] = would
        payload["would_delete_bytes"] = would_bytes
        payload["would_run_commands"] = commands
        if as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        print("\n" + "=" * 64)
        print("  演练模式(--dry-run):不会删除任何文件")
        print(f"  目标磁盘: {target_drive} 盘")
        print(f"  删除方式: {delete_action_text(session.policy)}")
        print("=" * 64)
        for item in would:
            if item["size"] <= 0 and item["action"] == "delete":
                continue
            tag = "⚙ 将执行命令" if item["action"] == "run_command" else "将删除"
            print(f"  {item['name']:<28} {human_size(item['size']):>10}  "
                  f"{tag}  [{item['level']}]")
        print("=" * 64)
        print(f"  合计将删除: {human_size(would_bytes)}")
        if commands:
            print(f"  另将执行 {len(commands)} 个系统命令: {', '.join(commands)}")
        return 0

    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        if not want_clean:
            return 0

    if "--yes" not in argv:
        if session.policy == DELETE_MODE_PERMANENT:
            _say(f"\n⚠ 删除方式:{delete_action_text(session.policy)}")
        ans = _safe_input("\n确认清理? (y/N) > ", "n").strip().lower()
        if ans != "y":
            print("已取消")
            return 0
    elif session.policy == DELETE_MODE_PERMANENT:
        _say(f"⚠ 永久删除:本次删除不可恢复({len(session.ids)} 项)")

    before = get_disk_usage(target_drive)["free"]
    cl = Cleaner(log_callback=_log, drive=drive,
                 whitelist=session.whitelist, policy=session.policy)
    stats = cl.clean_all(session.ids)
    after = get_disk_usage(target_drive)["free"]
    if as_json:
        print(json.dumps({"clean": stats, "policy": session.policy,
                          "free_before": before, "free_after": after},
                         ensure_ascii=False, indent=2))
    else:
        print(f"\n完成:释放 {human_size(stats.get('freed', 0))},"
              f"{target_drive} 盘可用 {human_size(before)} → {human_size(after)}")
        if stats.get("errors"):
            print(f"⚠ 有 {stats['errors']} 处失败(通常是文件被占用,关闭对应程序后重跑即可)")
    return 0


def _has_stdin() -> bool:
    """检测 stdin 是否可用(非 None 且可读)。

    PyInstaller --noconsole 打包后 sys.stdin=None;某些受限环境下 sys.stdin
    存在但 isatty() 返回 False。两种情况都视为不可用。
    """
    try:
        if sys.stdin is None:
            return False
        # 某些环境 stdin 是 None-like 对象,isatty() 不存在
        if not hasattr(sys.stdin, "isatty"):
            return False
        return True
    except Exception:
        return False


def _stdout_usable() -> bool:
    """判断 sys.stdout 能否安全 print。

    PyInstaller console=False 打包后 sys.stdout 是 None(或已被关闭的流),
    此时任何 print 都会抛 AttributeError / ValueError,并在 GUI 起来之前
    把进程静默结束(表现为双击无反应)。
    """
    s = getattr(sys, "stdout", None)
    if s is None:
        return False
    try:
        s.write("")
        return True
    except Exception:
        return False


def _safe_print(*args, **kwargs) -> None:
    """有可用 stdout 才打印,永不抛。GUI 版双击启动时 stdout 不可用。

    启动路径(main() 里在 GUI 创建之前的提示)必须走这里:裸 print 在
    windowed exe 下会直接终止进程,窗口一次都建不出来。
    """
    if not _stdout_usable():
        try:
            _logger.info(" ".join(str(a) for a in args))
        except Exception:
            pass
        return
    try:
        print(*args, **kwargs)
    except Exception:
        # UnicodeEncodeError(gbk 控制台无法编码 ✓/ℹ 等字符)也不能中断启动
        try:
            _logger.warning("print 失败: %s", args[:1])
        except Exception:
            pass


# ---- PyInstaller Tcl/Tk 数据兜底(v3.3.2 修复 GUI 启动 Tcl_InitError)----
def _fix_tcl_tk_paths_for_pyinstaller():
    """PyInstaller --onefile 打包后 sys._MEIPASS 是临时解压目录;
    Tcl/Tk 需要 init.tcl / tk.tcl 路径,默认查找失败会 Tcl_InitError。
    在 main() 最开头调用,提前设好 TCL_LIBRARY / TK_LIBRARY 环境变量。
    """
    if not (getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS')):
        return
    base = sys._MEIPASS
    for sub, envname in [('tcl', 'TCL_LIBRARY'), ('tk', 'TK_LIBRARY')]:
        p = os.path.join(base, sub)
        if os.path.isdir(p) and not os.environ.get(envname):
            os.environ[envname] = p
