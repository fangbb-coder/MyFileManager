"""
engine.cli —— 交互式 CLI 与无 GUI 脚本化模式(零 tkinter 依赖)
===========================================================

搬迁自 cleaner.py 的「CLI / 入口」与「无 GUI 脚本化模式」两段。

一处必要的改写(仅此一处):
  原 run_headless() 在 --json 缺省、且 _headless_redirect_stdout() 返回了
  恢复函数时,会 `import tkinter` 弹一个「报告已保存到 …」的 messagebox。
  引擎层不能 import tkinter,故改为调用可选的 UI 钩子 `_report_notifier`
  (默认 None)。cleaner.py 的兼容壳会把它接到原来的弹窗实现上,行为等价。
"""

import json
import sys
from datetime import datetime
from pathlib import Path

from engine.constants import APP_NAME, APP_VERSION, _APP_DIR
from engine.disk import get_disk_usage, human_size, normalize_drive
from engine.profile import _mp
from engine.scanner import Scanner, _target_is_system_only, load_whitelist
from engine.winapi import is_admin
from engine.cleaner import Cleaner
from engine.analyzer import Analyzer
from engine.session import prepare_session
from engine.targets import (
    CLEAN_TARGETS, DELETE_POLICY, MACHINE_TARGET_IDS, DeletePolicy, Level,
    _SYSTEM_DRIVE,
)

# 可选 UI 钩子:签名 notify(out_file: str) -> None;None 表示不提示。
# cleaner.py 兼容壳会把它接到原来的 messagebox 弹窗上。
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
        # T1FIX(P1-1):CLI 也加载白名单,且默认不执行 advanced 项。
        # 以前这里一句 y/N 就把 106 个 target 全清了。
        session = prepare_session(
            CLEAN_TARGETS, whitelist=load_whitelist(), allow_advanced=False,
        )
        for note in session["notes"]:
            print(f"ℹ {note}")
        ids = [t["id"] for t in session["targets"]]
        sc = Scanner(log_callback=lambda *a, **kw: print(*a))
        sc.scan_all(ids)
        confirm = _safe_input("\n确认清理? (y/N) > ", "n").strip().lower()
        if confirm == "y":
            Cleaner(log_callback=lambda *a, **kw: print(*a),
                    whitelist=session["whitelist"],
                    policy=session["policy"]).clean_all(ids)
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
            "protect_prefixes": _mp.PROTECT_PREFIXES if hasattr(_mp, "PROTECT_PREFIXES") else [],
            "allowlist": _mp.DELETE_ALLOWLIST if hasattr(_mp, "DELETE_ALLOWLIST") else [],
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
    print(f"\n  保护路径前缀 ({len(_mp.protect_prefixes())} 条,一律不动):")
    for p in (_mp.PROTECT_PREFIXES if hasattr(_mp, "PROTECT_PREFIXES") else [])[:20]:
        print(f"    - {p}")
    print(f"\n  精确豁免 ({len(_mp.allowlist_paths())} 条,位于受保护目录下但允许删除):")
    for p in (_mp.DELETE_ALLOWLIST if hasattr(_mp, "DELETE_ALLOWLIST") else [])[:20]:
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
            # 引擎层不 import tkinter:报告提示改走可选 UI 钩子。
            # cleaner.py 的兼容壳会把 _report_notifier 接到原来那个
            # messagebox 弹窗上(见 cleaner.py 的 _install_report_notifier),
            # 打包版双击运行时的行为与拆分前一致。
            if "--json" not in argv and _report_notifier is not None:
                try:
                    _report_notifier(_out_file)
                except Exception:
                    pass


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
        print("\n用法: cleaner.py [--profile] [--scan] [--clean] [--dry-run] "
              "[--level safe|local|caution|advanced|all] [--ids a,b] "
              "[--drive D] [--json] [--yes] [--allow-advanced] "
              "[--recycle|--purge]")
        print("  高级项(组件存储/休眠/卷影)默认不执行,需显式 --allow-advanced")
        print("  删除策略默认进回收站(--recycle),--purge 为永久删除")
        return 0

    # T1FIX(P1-1):--dry-run 只预览,不写任何文件、不执行任何系统命令
    dry_run = "--dry-run" in argv

    drive = normalize_drive(arg("--drive", "")) if "--drive" in argv else None

    try:
        targets = _headless_targets(arg("--ids", ""), arg("--level", "all"))
    except ValueError as e:
        print(f"错误: {e}")
        return 2
    if not targets:
        print("没有匹配到任何清理项")
        return 2

    # 选非系统盘时,系统级命令项(DISM/休眠/卷影/cleanmgr)不执行
    # T1FIX(P1-1):系统级命令项/高级项/白名单统一由 prepare_session 判定,
    # 与 GUI 走同一套逻辑。
    use_policy = (DeletePolicy.PURGE if "--purge" in argv
                  else DeletePolicy.RECYCLE)
    all_requested = list(targets)
    session = prepare_session(
        targets,
        whitelist=load_whitelist(),      # CLI 不再绕过用户白名单
        allow_advanced="--allow-advanced" in argv,
        admin=is_admin(),
        drive=drive,
        policy=use_policy,
    )
    targets = session["targets"]
    kept_ids = {t["id"] for t in targets}
    skipped_admin = [t["id"] for t in all_requested if t["id"] not in kept_ids]
    if not as_json:
        for note in session["notes"]:
            print(f"⚠ {note}")

    def _log(*a, **kw):
        if not as_json:
            print(*a, **kw)

    sc = Scanner(log_callback=_log, drive=drive)
    sc.scan_all([t["id"] for t in targets])

    target_drive = drive or _SYSTEM_DRIVE
    total = sum(r.get("size", 0) for r in sc.results.values())
    if as_json:
        payload = {
            "disk": get_disk_usage(target_drive),
            "drive": target_drive,
            "total_cleanable": total,
            "skipped_admin_only": skipped_admin,
            "results": {
                tid: {
                    "name": next((t["name"] for t in targets if t["id"] == tid), tid),
                    "level": next((t["level"].value for t in targets if t["id"] == tid), ""),
                    "source": next((t.get("source", "builtin") for t in targets
                                    if t["id"] == tid), "builtin"),
                    "size": r.get("size", 0),
                    "files": r.get("files", 0),
                    "exists": r.get("exists", False),
                }
                for tid, r in sc.results.items()
            },
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        if not want_clean:
            return 0
    else:
        print("\n" + "=" * 64)
        print(f"  目标磁盘: {target_drive} 盘")
        print(f"  可清理合计: {human_size(total)}")
        print("=" * 64)
        for tid, r in sorted(sc.results.items(), key=lambda kv: -kv[1].get("size", 0)):
            if r.get("size", 0) <= 0:
                continue
            t = next((x for x in targets if x["id"] == tid), None)
            name = t["name"] if t else tid
            lv = t["level"].value if t else ""
            mark = "★" if (t and t.get("source") == "machine") else " "
            print(f"  {mark} {name:<28} {human_size(r['size']):>10}  [{lv}]")
        print("=" * 64)

    if not want_clean:
        return 0

    if "--yes" not in argv:
        ans = _safe_input("\n确认清理? (y/N) > ", "n").strip().lower()
        if ans != "y":
            print("已取消")
            return 0

    if dry_run:
        # T1FIX(P1-1):只报告,不动任何文件
        print("\n[dry-run] 以下动作**未执行**,仅预览:")
        for t in targets:
            r = sc.results.get(t["id"], {})
            if r.get("size", 0) <= 0:
                continue
            way = "永久删除" if use_policy == DeletePolicy.PURGE else "移入回收站"
            print(f"  · {t['name']} [{t['level'].value}] "
                  f"{human_size(r['size'])} / {r.get('files', 0)} 个文件 → {way}")
        print(f"[dry-run] 删除策略: {use_policy.value}")
        return 0

    if "--yes" not in argv:
        ans = _safe_input("\n确认清理? (y/N) > ", "n").strip().lower()
        if ans != "y":
            print("已取消")
            return 0

    before = get_disk_usage(target_drive)["free"]
    cl = Cleaner(log_callback=_log, drive=drive,
                 whitelist=session["whitelist"], policy=use_policy)
    stats = cl.clean_all([t["id"] for t in targets])
    after = get_disk_usage(target_drive)["free"]
    if as_json:
        print(json.dumps({"clean": stats, "free_before": before,
                          "free_after": after}, ensure_ascii=False, indent=2))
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
