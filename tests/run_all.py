"""一键跑完全部测试套件，输出汇总表。

用法（在项目根目录）:
    python tests/run_all.py

设计要点：
  · 每个套件在**独立子进程**里跑 —— 套件之间会各自 import cleaner / 建 Tk / 改
    环境变量，同进程连跑会互相污染，出问题也难判断是谁的锅。
  · 强制 PYTHONIOENCODING=utf-8，避免中文断言信息在 GBK 控制台下乱码。
  · 结果解析兼容三种输出风格：自研 runner（`72 passed, 0 failed`）、
    中文 runner（`通过: 98   失败: 0`）、标准 unittest（`Ran N tests / OK`）。
  · 失败不中断：全套跑完再给总账，也把失败明细打出来。
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _force_utf8_stdio() -> None:
    """让本脚本自己的输出也走 UTF-8。

    Windows 控制台默认 GBK，打印 ▶ / ✓ / ✗ 这类字符会直接
    UnicodeEncodeError —— 汇总脚本自己先崩了就没意义了。
    子进程那边由 run_suite() 里的 PYTHONIOENCODING 保证。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


_force_utf8_stdio()

# (套件脚本, 显示名, 说明)
# 顺序有讲究：先跑纯逻辑回归，再跑引擎/UI 冒烟，最后跑依赖 GUI 的页面冒烟。
SUITES = [
    ("test_all.py", "单元测试", "引擎核心 / P0 安全 / 配置校验"),
    ("test_functional.py", "功能测试", "扫描 / 清理 / 删除语义"),
    ("test_machine_profile.py", "规则档案", "保护名单 / 豁免 / 本机清理项"),
    ("test_folder_compare.py", "文件夹同步", "差异判定 / 同步删除"),
    ("test_dir_compare.py", "目录比较", "目录树 / 内容 diff"),
    ("test_sync_safety.py", "同步安全", "源目录缺失 / 扫描错误 / 原子复制"),
    ("test_ui_components.py", "UI 组件", "日志缓冲 / TaskRunner / 策略文案"),
    ("test_ui_pages.py", "页面层", "相同文件删除语义（替身 core）"),
    ("test_engine_import.py", "引擎独立性", "无 tkinter 可导入 / 变异测试"),
    ("smoke_ui_pages_real_core.py", "八页冒烟", "真引擎构造全部页面"),
]

# 解析结果的正则，(通过, 失败, 跳过)
PATTERNS = [
    # 自研 runner: "=== 72 passed, 0 failed ==="
    re.compile(r"(?P<p>\d+)\s+passed,\s+(?P<f>\d+)\s+failed"),
    # 中文 runner（带冒号）: "通过: 98    失败: 0    跳过: 0"
    re.compile(r"通过[:：]\s*(?P<p>\d+)\s+失败[:：]\s*(?P<f>\d+)(?:\s+跳过[:：]\s*(?P<s>\d+))?"),
    # 中文 runner（不带冒号）: "通过 5  失败 2"
    re.compile(r"通过\s+(?P<p>\d+)\s+失败\s+(?P<f>\d+)(?:\s+跳过\s+(?P<s>\d+))?"),
    # 中文简写: "通过 17 / 失败 0"
    re.compile(r"通过\s+(?P<p>\d+)\s*/\s*失败\s+(?P<f>\d+)"),
    # 标准 unittest: "Ran 16 tests" + "OK"
    re.compile(r"Ran\s+(?P<p>\d+)\s+tests?\b"),
]


def parse_result(text: str) -> tuple[int, int, int]:
    """从套件输出里解析 (通过, 失败, 跳过)。解析不到返回 (-1, -1, 0)。"""
    passed = failed = skipped = 0
    found = False
    for pat in PATTERNS:
        m = pat.search(text)
        if not m:
            continue
        gd = m.groupdict()
        p = int(gd.get("p") or 0)
        f = int(gd.get("f") or 0)
        s = int(gd.get("s") or 0)
        # unittest 风格没有 failed 字段，用 FAILED 出现与否兜底
        if "f" not in gd or gd.get("f") is None:
            f = 1 if re.search(r"^FAILED", text, re.MULTILINE) else 0
        passed, failed, skipped = p, f, s
        found = True
        break
    if not found:
        return -1, -1, 0
    return passed, failed, skipped


def run_suite(filename: str) -> tuple[int, int, int, str, float]:
    """跑一个套件，返回 (通过, 失败, 跳过, 输出, 耗时秒)。"""
    script = ROOT / "tests" / filename
    if not script.exists():
        return -1, -1, 0, f"文件不存在: {script}", 0.0
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    t0 = time.time()
    try:
        proc = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=900,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return -1, -1, 0, "超时（>900s）", time.time() - t0
    elapsed = time.time() - t0
    p, f, s = parse_result(out)
    # 解析成功但子进程异常退出、且没有失败计数 → 视为崩了
    if p >= 0 and f == 0 and proc.returncode != 0:
        f = 1
    return p, f, s, out, elapsed


def main() -> int:
    print("=" * 78)
    print(f"  文件管理大师 V1.0 · 测试总汇    {ROOT}")
    print(f"  Python {sys.version.split()[0]}  {sys.platform}")
    print("=" * 78)

    rows = []
    failures = []          # (套件名, 输出) 用于末尾打明细
    total_p = total_f = total_s = 0
    t_start = time.time()

    for filename, label, desc in SUITES:
        print(f"\n▶ {label} ({filename}) —— {desc}")
        p, f, s, out, elapsed = run_suite(filename)
        if p < 0:
            print(f"  ✗ 无法判定结果（{elapsed:.1f}s）")
            rows.append((label, filename, "?", "?", "?", elapsed))
            total_f += 1
            failures.append((f"{label} / {filename}", out))
            continue
        mark = "✓" if f == 0 else "✗"
        extra = f"  跳过 {s}" if s else ""
        print(f"  {mark} 通过 {p}  失败 {f}{extra}  ({elapsed:.1f}s)")
        rows.append((label, filename, str(p), str(f), str(s) if s else "-", elapsed))
        total_p += p
        total_f += f
        total_s += s
        if f:
            failures.append((f"{label} / {filename}", out))

    total_elapsed = time.time() - t_start

    # ---- 汇总表 ----
    print("\n" + "=" * 78)
    print(f"{'套件':<12}{'文件':<28}{'通过':>6}{'失败':>6}{'跳过':>6}{'耗时':>9}")
    print("-" * 78)
    for label, filename, p, f, s, elapsed in rows:
        print(f"{label:<12}{filename:<28}{p:>6}{f:>6}{s:>6}{elapsed:>8.1f}s")
    print("-" * 78)
    print(f"{'合计':<12}{'':<28}{total_p:>6}{total_f:>6}{total_s:>6}{total_elapsed:>8.1f}s")
    print("=" * 78)

    if failures:
        print("\n失败明细：")
        for name, out in failures:
            print("\n" + "-" * 78)
            print(f"【{name}】")
            # 只打 FAIL / 失败 相关行 + 末尾几行，避免刷屏
            lines = out.splitlines()
            hits = [ln for ln in lines if re.search(r"FAIL|失败|Error|Traceback|✗", ln)]
            for ln in hits[:25]:
                print("  " + ln)
            if not hits:
                for ln in lines[-15:]:
                    print("  " + ln)
        print("\n" + "=" * 78)
        print(f"结果：{total_f} 项失败。")
        return 1

    print(f"\n结果：全部通过（{total_p} 项）。")
    return 0


if __name__ == "__main__":
    sys.exit(main())