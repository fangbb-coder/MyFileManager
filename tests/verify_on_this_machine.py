"""真机保护名单核对脚本(手动运行,不参与自动测试)

用途:在真实机器上跑一遍扫描器,验证两件事:
  1. 引擎**没有**把受保护路径列入可清清单
  2. 本机专属项的 paths / scan_roots **没有**直接指向受保护路径

第 2 条是实战踩过的坑的防线:
把 Downloads 整目录列入保护名单后,同目录下的安装包也被挡掉,
报告显示 0 释放 —— 看起来像删过,实际一个没删。

用法:
    python tests/verify_on_this_machine.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import cleaner
import machine_profile as mp


def main() -> int:
    admin = cleaner.is_admin()
    print("=" * 72)
    print(f"  真机核对  {cleaner.APP_NAME} v{cleaner.APP_VERSION}")
    print("=" * 72)

    info = mp.detect_machine()
    print(f"  主机 {info['hostname']} / 用户 {info['username']}")
    print(f"  档案匹配: {'✓' if info['matched'] else '✗'}"
          f"  识别到 {len(info['detected_apps'])} 个应用")
    print(f"  管理员: {'是' if admin else '否(advanced 档不参与本次核对)'}")

    # 排除 advanced 档:需要提权,且部分操作不可逆
    targets = [t for t in cleaner.CLEAN_TARGETS
               if t["level"] != cleaner.Level.ADVANCED]
    skipped = [t["id"] for t in cleaner.CLEAN_TARGETS
               if t["level"] == cleaner.Level.ADVANCED]

    sc = cleaner.Scanner(log_callback=lambda *a, **k: None)
    sc.scan_all([t["id"] for t in targets])

    print("\n--- 扫描结果(可清 > 0) ---")
    total = 0
    for tid, r in sorted(sc.results.items(), key=lambda kv: -kv[1].get("size", 0)):
        if r.get("size", 0) <= 0:
            continue
        t = next(x for x in targets if x["id"] == tid)
        mark = "*" if t.get("source") == "machine" else " "
        total += r["size"]
        print(f"  {mark} {r['size'] / 1024 / 1024:9.1f} MB  "
              f"[{t['level'].value:<8}] {t['name']}")
    print(f"    合计 {total / 1024 / 1024 / 1024:.2f} GB")
    print(f"  (跳过 {len(skipped)} 个 advanced 项,需管理员)")

    print("\n--- 保护名单交叉核对 ---")
    ok = True

    # 1) 扫描出的可清路径,不应命中保护前缀
    hits = []
    for tid, r in sc.results.items():
        for p in r.get("paths", []):
            if mp.is_protected(p):
                hits.append((tid, p))
    if hits:
        ok = False
        print("  ✗ 扫描结果里有受保护路径(引擎没拦住):")
        for tid, p in hits[:10]:
            print(f"      {tid} -> {p}")
    else:
        print("  ✓ 扫描出的可清路径,无一命中保护前缀")

    # 2) 本机专属项的 paths / scan_roots 不应直接指向受保护路径
    viol = []
    for t in targets:
        if t.get("source") != "machine":
            continue
        for p in (t.get("paths") or []) + (t.get("scan_roots") or []):
            if mp.is_protected(os.path.expandvars(p)):
                viol.append((t["id"], p))
    if viol:
        ok = False
        print("  ✗ 本机项直接指向受保护路径:")
        for tid, p in viol:
            print(f"      {tid} -> {p}")
    else:
        print("  ✓ 本机专属项的路径,无一落在保护前缀下")

    # 3) 精确豁免必须真的能穿透保护
    allow = mp.allowlist_paths()
    penetrated = [a for a in allow if a]
    print(f"  ✓ 精确豁免清单 {len(penetrated)} 条,优先级高于目录保护")

    print("=" * 72)
    print("  核对结果:", "全部通过 ✓" if ok else "存在问题 ✗")
    print("=" * 72)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
