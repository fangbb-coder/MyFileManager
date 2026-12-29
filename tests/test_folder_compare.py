"""文件夹比较 + 双侧复制 + 清理项分组全选的回归测试

用法: py tests/test_folder_compare.py

覆盖 2026-12-19 新增的三项能力:
  1) 清理页分组「全选 / 反选」只作用于本组档位
  2) SyncEngine.compare_directories 支持只比较不操作 + 按内容哈希判定
  3) 复制后重新比较能反映差异状态变化
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import cleaner
from cleaner import CLEAN_TARGETS, Level
from file_sync import SyncEngine
from fm_utils import copy_file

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


# ====================== 1. 清理项分组选择 ======================

def test_group_levels():
    section("清理项分组档位")
    buckets = {}
    for t in CLEAN_TARGETS:
        buckets.setdefault(t.get("level").value, []).append(t["id"])
    for lvl in ("safe", "local", "caution", "advanced"):
        check(f"存在 {lvl} 分组", lvl in buckets, f"实际: {list(buckets)}")
    check("谨慎组非空", len(buckets.get("caution", [])) > 0)
    check("高级组非空", len(buckets.get("advanced", [])) > 0)


def test_group_check_helper():
    section("分组全选/反选逻辑")
    # CleanerTab._set_group_checked 依赖实例属性，这里直接复用其分组 id 计算逻辑
    tab = cleaner.CleanerTab.__new__(cleaner.CleanerTab)
    ids = tab._group_target_ids((Level.CAUTION,))
    check("谨慎组能取到 id", len(ids) > 0)
    levels = {t.get("level").value for t in CLEAN_TARGETS if t["id"] in ids}
    check("取到的全是谨慎档", levels == {"caution"}, f"实际: {levels}")

    adv = tab._group_target_ids((Level.ADVANCED,))
    adv_levels = {t.get("level").value for t in CLEAN_TARGETS if t["id"] in adv}
    check("高级档独立于谨慎档", adv_levels == {"advanced"}, f"实际: {adv_levels}")
    check("谨慎与高级不相交", not (set(ids) & set(adv)))


# ====================== 2. 只比较不操作 ======================

def _make_tree(root: Path, files: dict):
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)


def test_compare_only():
    section("只比较不操作")
    tmp = Path(tempfile.mkdtemp(prefix="cmp_"))
    try:
        a = tmp / "A"
        b = tmp / "B"
        a.mkdir()
        b.mkdir()
        _make_tree(a, {"same.txt": b"hello", "only_a.txt": b"aaa", "diff.txt": b"111"})
        _make_tree(b, {"same.txt": b"hello", "only_b.txt": b"bbb", "diff.txt": b"222"})

        # 对齐 same.txt 的修改时间：默认模式(size+mtime)才可能判为相同
        import os as _os
        st = (a / "same.txt").stat()
        _os.utime(b / "same.txt", (st.st_atime, st.st_mtime))
        # diff.txt 大小相同、只有内容不同：默认模式靠 mtime 才能判「不同」,
        # 这里显式拉开 5 秒,避免同一时钟节拍写入导致判定随文件系统抖动。
        st_diff = (a / "diff.txt").stat()
        _os.utime(b / "diff.txt", (st_diff.st_atime, st_diff.st_mtime + 5))

        before = sorted(p.name for p in b.iterdir())
        engine = SyncEngine()
        result = engine.compare_directories(str(a), str(b))
        after = sorted(p.name for p in b.iterdir())

        check("比较不写任何文件", before == after, f"{before} → {after}")
        status = {rel: st for rel, st, _pa, _pb in result}
        check("识别仅 A 存在", status.get("only_a.txt") == "only_a", str(status))
        check("识别仅 B 存在", status.get("only_b.txt") == "only_b", str(status))
        check("识别内容不同", status.get("diff.txt") == "different", str(status))
        check("识别相同", status.get("same.txt") == "same", str(status))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_compare_hash_mode():
    section("按内容哈希比较")
    tmp = Path(tempfile.mkdtemp(prefix="cmphash_"))
    try:
        a = tmp / "A"
        b = tmp / "B"
        a.mkdir()
        b.mkdir()
        # 同大小、同 mtime，内容不同 → 仅按 size+mtime 会误判为相同
        (a / "x.bin").write_bytes(b"A" * 100)
        (b / "x.bin").write_bytes(b"B" * 100)
        import os as _os
        st = (a / "x.bin").stat()
        _os.utime(b / "x.bin", (st.st_atime, st.st_mtime))

        engine = SyncEngine()
        plain = {rel: stt for rel, stt, _pa, _pb in
                 engine.compare_directories(str(a), str(b))}
        check("默认模式同大小同时间判为相同", plain.get("x.bin") == "same", str(plain))

        hashed = {rel: stt for rel, stt, _pa, _pb in
                  engine.compare_directories(str(a), str(b), compute_hash=True)}
        check("哈希模式识别为不同", hashed.get("x.bin") == "different", str(hashed))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_compare_ignore_patterns():
    section("比较忽略规则")
    tmp = Path(tempfile.mkdtemp(prefix="cmpign_"))
    try:
        a = tmp / "A"
        b = tmp / "B"
        a.mkdir()
        b.mkdir()
        _make_tree(a, {"keep.txt": b"k", "skip.tmp": b"t"})
        _make_tree(b, {"keep.txt": b"k"})
        engine = SyncEngine()
        result = engine.compare_directories(str(a), str(b), ignore_patterns="*.tmp")
        rels = {rel for rel, _st, _pa, _pb in result}
        check("被忽略的文件不参与比较", "skip.tmp" not in rels, str(rels))
        check("未忽略的文件仍参与比较", "keep.txt" in rels, str(rels))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ====================== 3. 复制后差异自动同步 ======================

def test_copy_then_compare_updates():
    section("复制后差异状态自动同步")
    tmp = Path(tempfile.mkdtemp(prefix="cmpcopy_"))
    try:
        a = tmp / "A"
        b = tmp / "B"
        a.mkdir()
        b.mkdir()
        _make_tree(a, {"only_a.txt": b"aaa"})
        _make_tree(b, {"only_b.txt": b"bbb"})

        engine = SyncEngine()
        before = {rel: stt for rel, stt, _pa, _pb in
                  engine.compare_directories(str(a), str(b))}
        check("复制前 A 独有", before.get("only_a.txt") == "only_a", str(before))
        check("复制前 B 独有", before.get("only_b.txt") == "only_b", str(before))

        # 复制 A 侧 only_a.txt → B
        src = a / "only_a.txt"
        dst = b / "only_a.txt"
        check("复制成功", copy_file(str(src), str(dst), overwrite=True))
        check("目标文件已存在", dst.exists())

        after = {rel: stt for rel, stt, _pa, _pb in
                 engine.compare_directories(str(a), str(b))}
        check("复制后不再仅 A 存在", after.get("only_a.txt") == "same", str(after))
        check("复制后 B 独有仍在", after.get("only_b.txt") == "only_b", str(after))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_copy_to_left_direction():
    section("复制到左侧(B → A)")
    tmp = Path(tempfile.mkdtemp(prefix="cmpleft_"))
    try:
        a = tmp / "A"
        b = tmp / "B"
        a.mkdir()
        b.mkdir()
        _make_tree(b, {"from_b.txt": b"bbb"})
        src = b / "from_b.txt"
        dst = a / "from_b.txt"
        check("B → A 复制成功", copy_file(str(src), str(dst), overwrite=True))
        engine = SyncEngine()
        status = {rel: stt for rel, stt, _pa, _pb in
                  engine.compare_directories(str(a), str(b))}
        check("复制后两侧一致", status.get("from_b.txt") == "same", str(status))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)




def main():
    """按顺序执行全部用例(仅直接运行时调用)。"""
    # ====================== 执行 ======================
    test_group_levels()
    test_group_check_helper()
    test_compare_only()
    test_compare_hash_mode()
    test_compare_ignore_patterns()
    test_copy_then_compare_updates()
    test_copy_to_left_direction()


    # ====================== 总结 ======================
    print(f"\n{'=' * 50}")
    print(f"通过: {PASS}    失败: {FAIL}")
    if ERRORS:
        print("\n失败详情:")
        for e in ERRORS:
            print(f"  - {e}")
    print("=" * 50)

    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
