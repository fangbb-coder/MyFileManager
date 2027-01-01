"""目录树比较引擎（dir_compare）单元测试

用法: py tests/test_dir_compare.py

覆盖 Beyond Compare 风格比较的八个模块里最核心的部分：
  目录扫描 / 文件匹配 / 差异识别 / 差异可视化所需的状态 / 过滤 / 内容比较
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from dir_compare import (
    DirEntry, Status,
    compare_trees, compare_text_files, compare_binary_files, is_text_file,
)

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


def _tree(root: Path, files: dict):
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)


def _flat(root: DirEntry):
    """把树拍平成 {rel_path: node}。"""
    return {n.rel_path: n for n in root.walk() if n.rel_path}


def _make_dirs():
    tmp = Path(tempfile.mkdtemp(prefix="dc_"))
    a = tmp / "A"
    b = tmp / "B"
    a.mkdir()
    b.mkdir()
    return tmp, a, b


# ====================== 1. 目录扫描 + 差异识别 ======================

def test_basic_tree():
    section("目录扫描与差异识别")
    tmp, a, b = _make_dirs()
    try:
        _tree(a, {
            "config/app.json": b'{"v":1}',
            "config/extra.ini": b"AAA",
            "settings.ini": b"AAA",
            "new.dll": b"new",
            "sub/deep/x.txt": b"deep",
        })
        _tree(b, {
            "config/app.json": b'{"v":1}',
            "settings.ini": b"BBB",
            "old.dll": b"old",
            "sub/deep/x.txt": b"deep",
        })
        import os as _os
        for rel in ("config/app.json", "sub/deep/x.txt"):
            st = (a / rel).stat()
            _os.utime(b / rel, (st.st_atime, st.st_mtime))

        root = compare_trees(str(a), str(b))
        nodes = _flat(root)

        check("目录节点存在", "config" in nodes, list(nodes))
        check("子目录节点存在", "sub/deep" in nodes, list(nodes))
        check("文件节点存在", "settings.ini" in nodes, list(nodes))

        check("相同文件判为 same",
              nodes["config/app.json"].status == Status.SAME,
              nodes["config/app.json"].status)
        check("内容不同判为 different",
              nodes["settings.ini"].status == Status.DIFFERENT,
              nodes["settings.ini"].status)
        check("仅左侧判为 only_a",
              nodes["new.dll"].status == Status.ONLY_A, nodes["new.dll"].status)
        check("仅右侧判为 only_b",
              nodes["old.dll"].status == Status.ONLY_B, nodes["old.dll"].status)

        # 目录状态：含差异子项的目录应为 different
        check("含差异子项的目录判为 different",
              nodes["config"].status == Status.DIFFERENT, nodes["config"].status)
        # 全同子树的目录应为 same
        check("全同子树的目录判为 same",
              nodes["sub/deep"].status == Status.SAME, nodes["sub/deep"].status)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_stats_counts():
    section("子树统计")
    tmp, a, b = _make_dirs()
    try:
        _tree(a, {"same.txt": b"s", "diff.txt": b"1", "only_a.txt": b"a"})
        _tree(b, {"same.txt": b"s", "diff.txt": b"2", "only_b.txt": b"b"})
        import os as _os
        st = (a / "same.txt").stat()
        _os.utime(b / "same.txt", (st.st_atime, st.st_mtime))

        root = compare_trees(str(a), str(b))
        counts = root.counts
        check("总数正确", counts["total"] == 4, counts)
        check("相同数正确", counts["same"] == 1, counts)
        check("仅左数正确", counts["only_a"] == 1, counts)
        check("仅右数正确", counts["only_b"] == 1, counts)
        check("不同数正确", counts["different"] == 1, counts)
        check("差异总数 = 3", root.diff_count() == 3, root.diff_count())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_hash_compare():
    section("按内容(MD5)比较")
    tmp, a, b = _make_dirs()
    try:
        (a / "x.bin").write_bytes(b"A" * 100)
        (b / "x.bin").write_bytes(b"B" * 100)
        import os as _os
        st = (a / "x.bin").stat()
        _os.utime(b / "x.bin", (st.st_atime, st.st_mtime))

        plain = _flat(compare_trees(str(a), str(b), compute_hash=False))
        check("快速模式(仅大小+时间)判为相同",
              plain["x.bin"].status == Status.SAME, plain["x.bin"].status)

        hashed = _flat(compare_trees(str(a), str(b), compute_hash=True))
        check("哈希模式识别为不同",
              hashed["x.bin"].status == Status.DIFFERENT, hashed["x.bin"].status)

        default = _flat(compare_trees(str(a), str(b)))
        check("默认走哈希模式(准确)",
              default["x.bin"].status == Status.DIFFERENT, default["x.bin"].status)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_ignore_patterns():
    section("忽略规则")
    tmp, a, b = _make_dirs()
    try:
        _tree(a, {"keep.txt": b"k", "skip.tmp": b"t", "skipdir/x.txt": b"x"})
        _tree(b, {"keep.txt": b"k"})
        nodes = _flat(compare_trees(str(a), str(b), ignore_patterns="*.tmp, skipdir"))
        check("被忽略的文件不出现", "skip.tmp" not in nodes, list(nodes))
        check("被忽略的目录不出现", "skipdir" not in nodes, list(nodes))
        check("被忽略目录下的文件也不出现", "skipdir/x.txt" not in nodes, list(nodes))
        check("未忽略的文件仍在", "keep.txt" in nodes, list(nodes))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_manual_ignore():
    section("手动忽略单个路径")
    tmp, a, b = _make_dirs()
    try:
        _tree(a, {"noise.txt": b"n", "keep.txt": b"k"})
        _tree(b, {"keep.txt": b"k"})
        nodes = _flat(compare_trees(str(a), str(b), ignored_paths={"noise.txt"}))
        check("手动忽略的文件不参与比较", "noise.txt" not in nodes, list(nodes))
        check("其他文件仍参与比较", "keep.txt" in nodes, list(nodes))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_empty_dir_compare():
    section("空目录与不存在目录")
    tmp, a, b = _make_dirs()
    try:
        root = compare_trees(str(a), str(b))
        check("两侧全空时无文件节点", root.counts["total"] == 0, root.counts)

        missing = compare_trees(str(a), str(tmp / "NOPE"))
        check("不存在的目录不崩", missing is not None)
        check("不存在的目录记为错误", bool(missing.error), missing.error)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_no_write_side_effects():
    section("比较不产生写操作")
    tmp, a, b = _make_dirs()
    try:
        _tree(a, {"f.txt": b"1"})
        _tree(b, {"g.txt": b"2"})
        before_a = sorted(os.listdir(a))
        before_b = sorted(os.listdir(b))
        compare_trees(str(a), str(b))
        check("左侧目录未被修改", sorted(os.listdir(a)) == before_a)
        check("右侧目录未被修改", sorted(os.listdir(b)) == before_b)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ====================== 2. 内容比较 ======================

def test_text_diff():
    section("文本行级差异")
    tmp, a, b = _make_dirs()
    try:
        (a / "t.txt").write_text("line1\nline2\nline3\n", encoding="utf-8")
        (b / "t.txt").write_text("line1\nCHANGED\nline3\n", encoding="utf-8")
        result = compare_text_files(str(a / "t.txt"), str(b / "t.txt"))
        check("检测到差异", result["identical"] is False, result)
        check("删除 1 行", result["removed"] == 1, result["removed"])
        check("新增 1 行", result["added"] == 1, result["added"])
        tags = {tag for tag, _t in result["lines"]}
        check("含 del 标记", "del" in tags, tags)
        check("含 add 标记", "add" in tags, tags)

        same = compare_text_files(str(a / "t.txt"), str(a / "t.txt"))
        check("同一文件判为相同", same["identical"] is True, same)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_binary_diff():
    section("二进制字节差异")
    tmp, a, b = _make_dirs()
    try:
        (a / "b.bin").write_bytes(b"\x00\x01\x02\x03\x04")
        (b / "b.bin").write_bytes(b"\x00\x01\xFF\x03\x04")
        result = compare_binary_files(str(a / "b.bin"), str(b / "b.bin"))
        check("检测到差异", result["identical"] is False, result)
        check("首个差异偏移正确", result["first_diff"] == 2, result["first_diff"])
        check("差异字节数为 1", result["diff_bytes"] == 1, result["diff_bytes"])

        same = compare_binary_files(str(a / "b.bin"), str(a / "b.bin"))
        check("相同文件判为一致", same["identical"] is True, same)
        check("一致时首差异为 -1", same["first_diff"] == -1, same["first_diff"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_is_text_file():
    section("文本/二进制判定")
    tmp, a, b = _make_dirs()
    try:
        (a / "t.txt").write_text("hello", encoding="utf-8")
        (a / "b.bin").write_bytes(b"\x00\x01\x02")
        (a / "g.txt").write_bytes("中文内容".encode("gbk"))
        check("纯文本判为文本", is_text_file(str(a / "t.txt")) is True)
        check("含 NUL 判为二进制", is_text_file(str(a / "b.bin")) is False)
        check("GBK 文本判为文本", is_text_file(str(a / "g.txt")) is True)
        check("不存在文件判为非文本", is_text_file(str(a / "nope.txt")) is False)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_diff_after_copy():
    section("复制后差异状态同步")
    tmp, a, b = _make_dirs()
    try:
        from fm_utils import copy_file
        _tree(a, {"only_a.txt": b"aaa"})
        _tree(b, {"other.txt": b"bbb"})

        before = _flat(compare_trees(str(a), str(b)))
        check("复制前判为仅左", before["only_a.txt"].status == Status.ONLY_A,
              before["only_a.txt"].status)

        copy_file(str(a / "only_a.txt"), str(b / "only_a.txt"), overwrite=True)
        after = _flat(compare_trees(str(a), str(b)))
        check("复制后两侧同内容判为相同",
              after["only_a.txt"].status == Status.SAME, after["only_a.txt"].status)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)




def main():
    """按顺序执行全部用例(仅直接运行时调用)。"""
    # ====================== 执行 ======================
    test_basic_tree()
    test_stats_counts()
    test_hash_compare()
    test_ignore_patterns()
    test_manual_ignore()
    test_empty_dir_compare()
    test_no_write_side_effects()
    test_text_diff()
    test_binary_diff()
    test_is_text_file()
    test_diff_after_copy()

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
