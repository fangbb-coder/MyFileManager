"""同步引擎与工具函数的安全回归测试（T2）

用法: cd MyFileManager; $env:PYTHONIOENCODING="utf-8"; python tests/test_sync_safety.py

覆盖的都是「会丢数据」的路径，改动前逐条能复现问题：
  1. 源目录不存在时 sync_delete 会把目标目录整盘清空
  2. 扫描出错（文件读不到）时 sync_delete 仍按不完整清单删除
  3. copy_file 覆盖失败时原目标文件被删掉（先删后复制）
  4. dir_compare 二进制逐字节比较、文本编码回退是假的
  5. 双向同步冲突静默丢一边、时间戳精度差异导致反复重写
  6. stop() 的日志被 _shutdown 吞掉、calculate_folder_sizes 一错全丢

注意：本文件刻意不经 cleaner.py 的导入链（%ROAMING% 规则校验属于
另一路工作），只依赖 fm_utils / file_sync / dir_compare。
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from dir_compare import (
    Status, compare_binary_files, compare_trees, compare_text_files, is_text_file,
)
from file_sync import CONFLICT_SUFFIX, SyncEngine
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


def list_of(path):
    """目录条目名列表，每次重新读取，避免 Path 迭代器被复用后为空。"""
    return sorted(p.name for p in list(Path(path).iterdir()))


def _flaky_getmtime(real_getmtime):
    """构造一个对 d2 目录抛 OSError 的 getmtime，其余路径原样透传。"""
    def flaky(path):
        if os.path.basename(str(path)) == "d2":
            raise OSError("模拟目录元数据不可读")
        return real_getmtime(path)
    return flaky


def _make_pair(prefix="syncsafe_"):
    tmp = Path(tempfile.mkdtemp(prefix=prefix))
    a = tmp / "A"
    b = tmp / "B"
    a.mkdir()
    b.mkdir()
    return tmp, a, b


def _tree(root: Path, files: dict):
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)


def _flat(root):
    """把树拍平成 {rel_path: node}。"""
    return {n.rel_path: n for n in root.walk() if n.rel_path}


# ====================== 1. P1-2 源目录校验 ======================

def test_missing_source_does_not_delete():
    section("源目录缺失不删目标（P1-2）")
    tmp, a, b = _make_pair()
    try:
        _tree(b, {"keep1.txt": b"1", "keep2.txt": b"2", "sub/x.txt": b"x"})
        engine = SyncEngine()
        ok = engine.sync_one_way(str(tmp / "NOT_EXIST"), str(b), sync_delete=True)
        left = sorted(str(p.relative_to(b)) for p in b.rglob("*"))
        check("缺失源目录返回失败", ok is False, ok)
        check("目标文件一个不少", (b / "keep1.txt").exists() and (b / "keep2.txt").exists(), left)
        check("目标子目录仍在", (b / "sub" / "x.txt").exists(), left)
        check("日志说明了中止原因",
              any("不存在" in line and "中止" in line for line in engine.get_log()),
              engine.get_log()[-3:])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_missing_dest_is_created_by_copy_but_validated():
    section("目标目录缺失 / 源目标是同一目录")
    tmp, a, b = _make_pair()
    try:
        _tree(a, {"f.txt": b"data"})
        engine = SyncEngine()
        ok = engine.sync_one_way(str(a), str(tmp / "NO_DEST"), sync_delete=False)
        check("目标目录不存在时同步失败（不半途开工）", ok is False, ok)

        ok_same = engine.sync_one_way(str(a), str(a), sync_delete=True)
        check("源与目标是同一目录时中止", ok_same is False, ok_same)
        check("同一目录没有被删空", (a / "f.txt").exists())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ====================== 2. P1-3 扫描错误保护 ======================

def test_scan_errors_block_delete():
    section("扫描错误时 sync_delete 中止（P1-3）")
    tmp, a, b = _make_pair()
    try:
        # 目标侧有 3 个多余文件，同步删除本会全删
        _tree(b, {"extra1.txt": b"1", "extra2.txt": b"2", "extra3.txt": b"3"})
        _tree(a, {"shared.txt": b"s"})

        engine = SyncEngine()
        # 直接模拟「源端有文件读不到」：让扫描报告错误
        original = engine._scan_files

        def fake_scan(root_dir, ignore_patterns=None, compute_hash=False):
            files, errors = original(root_dir, ignore_patterns, compute_hash)
            if os.path.normcase(os.path.abspath(root_dir)) == os.path.normcase(os.path.abspath(str(a))):
                # 模拟 get_file_info 失败：清单缺一项 + 记一次错误
                return files, errors + 1
            return files, errors

        engine._scan_files = fake_scan
        ok = engine.sync_one_way(str(a), str(b), sync_delete=True)
        survivors = sorted(p.name for p in b.iterdir())
        check("扫描有错误时仍返回完成状态", ok is True, ok)
        check("多余文件一个都没删", len(survivors) == 4, survivors)
        check("降级为仅报告差异",
              any("跳过同步删除" in line for line in engine.get_log()),
              engine.get_log()[-4:])
        check("日志列出了仅目标存在的文件",
              any("[仅目标存在]" in line for line in engine.get_log()),
              engine.get_log()[-4:])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_scan_errors_clean_run_still_deletes():
    section("无错误时 sync_delete 照常生效")
    tmp, a, b = _make_pair()
    try:
        _tree(a, {"shared.txt": b"s"})
        _tree(b, {"shared.txt": b"s", "extra.txt": b"x"})
        engine = SyncEngine()
        ok = engine.sync_one_way(str(a), str(b), sync_delete=True)
        check("同步成功", ok is True, ok)
        check("多余文件被删除", not (b / "extra.txt").exists(),
              sorted(p.name for p in b.iterdir()))
        check("共有文件仍在", (b / "shared.txt").exists())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_unreadable_source_file_counted_as_error():
    section("源端 get_file_info 失败记入 errors")
    tmp, a, b = _make_pair()
    try:
        _tree(a, {"ok.txt": b"fine"})
        engine = SyncEngine()
        import file_sync as fs_mod
        original = fs_mod.get_file_info
        try:
            def broken(path, compute_hash=False):
                if path.endswith("locked.txt"):
                    return None      # 模拟权限不足 / 被独占
                return original(path, compute_hash=compute_hash)
            fs_mod.get_file_info = broken
            (a / "locked.txt").write_bytes(b"secret")
            files, errors = engine._scan_files(str(a))
            check("读不到的文件不计入清单", "locked.txt" not in files, list(files))
            check("读不到的文件计入 errors", errors >= 1, errors)
            check("日志有明确记录",
                  any("计入扫描错误" in line for line in engine.get_log()),
                  engine.get_log())
        finally:
            fs_mod.get_file_info = original
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_scan_missing_dir_reports_error():
    section("_scan_files 对不存在目录返回错误而非空清单")
    tmp, a, _b = _make_pair()
    try:
        engine = SyncEngine()
        files, errors = engine._scan_files(str(tmp / "GONE"))
        check("清单为空", files == {}, files)
        check("errors 至少 1", errors >= 1, errors)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ====================== 3. P1-4 原子复制 ======================

def test_copy_file_failure_keeps_original():
    section("copy_file 失败保留原文件（P1-4）")
    tmp, a, b = _make_pair()
    try:
        original = b"ORIGINAL DATA - MUST SURVIVE"
        (b / "target.bin").write_bytes(original)
        engine_dummy = None  # 仅表明不涉及同步引擎

        # 源文件在复制过程中变得不可读：删掉它，让 shutil.copy2 抛错
        (a / "gone.bin").write_bytes(b"new content")
        ok_missing = copy_file(str(a / "nope.bin"), str(b / "target.bin"), overwrite=True)
        check("源文件不存在时返回 False", ok_missing is False, ok_missing)
        check("原目标文件内容未被破坏",
              (b / "target.bin").read_bytes() == original, (b / "target.bin").read_bytes())

        # 真正的复制失败：把目标路径指向一个已存在的目录
        (b / "isdir").mkdir()
        ok_type = copy_file(str(a / "gone.bin"), str(b / "isdir"), overwrite=True)
        check("目标被目录占用时返回 False", ok_type is False, ok_type)

        # 成功路径：覆盖后内容正确，且不留 .tmp 残渣
        ok = copy_file(str(a / "gone.bin"), str(b / "target.bin"), overwrite=True)
        check("正常覆盖成功", ok is True, ok)
        check("内容已替换", (b / "target.bin").read_bytes() == b"new content")
        leftovers = [p.name for p in list(b.iterdir()) if p.name.endswith(".tmp")]
        check("没有 .tmp 临时文件残留", leftovers == [], leftovers)
        entries = list_of(b)
        check("目录条目数正确", entries == ["isdir", "target.bin"], entries)
        check("被当作目标的目录未被破坏", (b / "isdir").is_dir())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_copy_file_no_overwrite_keeps_content():
    section("copy_file 不覆盖时保留原内容")
    tmp, a, b = _make_pair()
    try:
        (a / "s.txt").write_bytes(b"new")
        (b / "s.txt").write_bytes(b"old")
        ok = copy_file(str(a / "s.txt"), str(b / "s.txt"), overwrite=False)
        check("返回 False", ok is False, ok)
        check("原内容保留", (b / "s.txt").read_bytes() == b"old", (b / "s.txt").read_bytes())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ====================== 4. P2-8 二进制 / 文本比较 ======================

def test_binary_compare_blockwise():
    section("二进制整块比较（P2-8）")
    tmp, a, b = _make_pair()
    try:
        # 大文件、完全一致：走整块 != 快路径
        big = os.urandom(3 * 1024 * 1024)
        (a / "big.bin").write_bytes(big)
        (b / "big.bin").write_bytes(big)
        same = compare_binary_files(str(a / "big.bin"), str(b / "big.bin"))
        check("大文件一致判为 identical", same["identical"] is True, same)
        check("一致时 first_diff = -1", same["first_diff"] == -1, same)
        check("total 覆盖整个文件", same["total"] == len(big), same["total"])

        # 跨块的差异定位
        (b / "big.bin").write_bytes(big[:2 * 1024 * 1024] + b"\x00" + big[2 * 1024 * 1024 + 1:])
        diff = compare_binary_files(str(a / "big.bin"), str(b / "big.bin"))
        check("跨块差异被识别", diff["identical"] is False, diff)
        check("首个差异偏移正确", diff["first_diff"] == 2 * 1024 * 1024, diff["first_diff"])
        check("差异字节数为 1", diff["diff_bytes"] == 1, diff["diff_bytes"])

        # 长度不同：尾部多出的字节也要计
        (b / "big.bin").write_bytes(big + b"XYZ")
        longer = compare_binary_files(str(a / "big.bin"), str(b / "big.bin"))
        check("长度不同判为不同", longer["identical"] is False, longer)
        check("多出的 3 字节计数正确", longer["diff_bytes"] == 3, longer["diff_bytes"])
        check("首个差异在原文末尾", longer["first_diff"] == len(big), longer["first_diff"])

        # 小文件单字符差异（原有用例的回归点）
        (a / "s.bin").write_bytes(b"\x00\x01\x02\x03\x04")
        (b / "s.bin").write_bytes(b"\x00\x01\xFF\x03\x04")
        small = compare_binary_files(str(a / "s.bin"), str(b / "s.bin"))
        check("小文件差异偏移正确", small["first_diff"] == 2, small["first_diff"])
        check("小文件差异计 1", small["diff_bytes"] == 1, small["diff_bytes"])

        # 不存在的文件不抛异常
        err = compare_binary_files(str(a / "nope"), str(b / "s.bin"))
        check("读不到文件返回 error 而非崩溃", "error" in err and err["identical"] is False, err)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_text_encoding_fallback():
    section("文本编码回退（P2-8）")
    tmp, a, b = _make_pair()
    try:
        # GBK 中文：改前 errors="replace" 永远停在 utf-8，解出一堆 U+FFFD
        gbk_a = "第一行中文\n第二行\n第三行".encode("gbk")
        gbk_b = "第一行中文\n改动过的行\n第三行".encode("gbk")
        (a / "g.txt").write_bytes(gbk_a)
        (b / "g.txt").write_bytes(gbk_b)
        result = compare_text_files(str(a / "g.txt"), str(b / "g.txt"))
        check("GBK 文本能正确解码出中文",
              any("第一行中文" in text for _tag, text in result["lines"]),
              result["lines"])
        check("没有替换字符 U+FFFD",
              not any("\ufffd" in text for _tag, text in result["lines"]),
              [t for _g, t in result["lines"]])
        check("GBK 差异行数正确",
              result["added"] == 1 and result["removed"] == 1, result)

        # UTF-8 带 BOM 与无 BOM：首行不应因 BOM 而判不同
        (a / "bom.txt").write_bytes(b"\xef\xbb\xbfhello\nworld\n")
        (b / "bom.txt").write_bytes(b"hello\nworld\n")
        bom = compare_text_files(str(a / "bom.txt"), str(b / "bom.txt"))
        check("BOM 不影响行级相同判定", bom["identical"] is True, bom["lines"])

        # latin-1 兜底：任意字节都能读出来，不崩
        (a / "l.txt").write_bytes(b"\xff\xfe\x80abc\n")
        latin = compare_text_files(str(a / "l.txt"), str(a / "l.txt"))
        check("无法判定编码时也能读出文本", latin["identical"] is True, latin)

        # 判定是否为文本：latin-1 兜底后不应把任意二进制都当文本
        (a / "nul.bin").write_bytes(b"abc\x00def")
        check("含 NUL 仍是二进制", is_text_file(str(a / "nul.bin")) is False)
        gbk_path = a / "gb.txt"
        gbk_path.write_bytes("中文内容".encode("gbk"))
        check("GBK 文件判为文本", is_text_file(str(gbk_path)) is True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_text_diff_too_large():
    section("超大文本跳过行级 diff")
    tmp, a, b = _make_pair()
    try:
        payload = b"x" * (1024 * 1024)
        (a / "huge.txt").write_bytes(payload)
        (b / "huge.txt").write_bytes(payload + b"tail")
        result = compare_text_files(str(a / "huge.txt"), str(b / "huge.txt"),
                                    max_bytes=512 * 1024)
        check("标记 too_large", result.get("too_large") is True, result)
        check("不返回行级结果", result["lines"] == [], result["lines"])
        check("判为不相同", result["identical"] is False, result)
        check("有可展示的提示", bool(result.get("message")), result)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ====================== 5. P2-8 进度 / 取消 ======================

def test_compare_trees_progress_and_cancel():
    section("比较进度分批回调与取消（P2-8）")
    tmp, a, b = _make_pair()
    try:
        _tree(a, {f"d{i % 5}/f{i}.txt": b"same" for i in range(40)})
        _tree(b, {f"d{i % 5}/f{i}.txt": b"same" for i in range(40)})

        calls = []

        def progress(done, total):
            calls.append((done, total))

        compare_trees(str(a), str(b), progress_callback=progress)
        check("进度多次回调", len(calls) > 1, len(calls))
        check("最终回调到 100%", calls[-1][0] == calls[-1][1] and calls[-1][1] > 0, calls[-1])
        check("回调单调不回退",
              all(calls[i][0] <= calls[i + 1][0] for i in range(len(calls) - 1)), calls)

        # cancel_event 预先置位：应立即停下并给出取消标记
        event = threading.Event()
        event.set()
        cancelled = compare_trees(str(a), str(b), cancel_event=event)
        check("取消时返回树而不是抛异常", cancelled is not None)
        check("取消有明确标记", "取消" in cancelled.error, cancelled.error)

        # cancel_check 回调形式
        root = compare_trees(str(a), str(b), cancel_check=lambda: True)
        check("cancel_check 同样生效", "取消" in root.error, root.error)

        # 不取消时正常出结果
        normal = compare_trees(str(a), str(b))
        check("未取消时正常完成", normal.error == "", normal.error)
        check("未取消时统计到文件", normal.counts["total"] == 40, normal.counts)
        check("同内容判为 same", normal.counts["same"] == 40, normal.counts)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ====================== 6. P3 时间戳 / 冲突 / 日志 ======================

def test_mtime_tolerance():
    section("时间戳精度容忍（P3）")
    tmp, a, b = _make_pair()
    try:
        payload = b"same content here"
        (a / "f.txt").write_bytes(payload)
        (b / "f.txt").write_bytes(payload)
        # 模拟 FAT：两侧相差 1 秒但内容相同 —— 不应反复重写
        st = (a / "f.txt").stat()
        os.utime(b / "f.txt", (st.st_atime, st.st_mtime + 1.0))

        engine = SyncEngine()
        events = []
        engine.set_log_callback(events.append)
        ok = engine.sync_one_way(str(a), str(b))
        check("同步返回成功", ok is True, ok)
        check("1 秒差异不触发重写",
              not any("更新文件" in line for line in events), events)
        check("目标 mtime 未被改写",
              abs((b / "f.txt").stat().st_mtime - (st.st_mtime + 1.0)) < 0.5,
              (b / "f.txt").stat().st_mtime)

        # 明确更旧则不更新；明确更新（>=2s）才更新
        (a / "old.txt").write_bytes(b"older version")
        (b / "old.txt").write_bytes(b"newer version")
        sa = (a / "old.txt").stat().st_mtime
        os.utime(b / "old.txt", (sa + 10, sa + 10))
        engine2 = SyncEngine()
        engine2.sync_one_way(str(a), str(b))
        check("源更旧时目标不被覆盖",
              (b / "old.txt").read_bytes() == b"newer version", (b / "old.txt").read_bytes())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_two_way_conflict_copy():
    section("双向冲突生成 .conflict 副本（P3）")
    tmp, a, b = _make_pair()
    try:
        # 同时间、不同大小但内容是两边的版本 → 冲突，不能静默挑一边覆盖。
        # 冲突条件就是「mtime 相同 + size 不同」，所以长度必须不一样。
        (a / "c.txt").write_bytes(b"AAAA")
        (b / "c.txt").write_bytes(b"BBBBBB")
        st = (a / "c.txt").stat()
        os.utime(b / "c.txt", (st.st_atime, st.st_mtime))

        engine = SyncEngine()
        ok = engine.sync_two_way(str(a), str(b))
        check("双向同步报告失败（有冲突未自动解决）", ok is False, ok)
        check("日志报告冲突", any("冲突" in line for line in engine.get_log()),
              engine.get_log()[-6:])
        check("A 侧内容未被静默覆盖",
              (a / "c.txt").read_bytes() == b"AAAA", (a / "c.txt").read_bytes())
        check("B 侧内容未被静默覆盖",
              (b / "c.txt").read_bytes() == b"BBBBBB", (b / "c.txt").read_bytes())
        conflict_files = [p.name for p in list(b.iterdir()) if CONFLICT_SUFFIX in p.name]
        check("B 侧留下了冲突副本", conflict_files != [], list_of(b))

        # 时间明确更新的方向仍要同步过去，但旧版要留副本
        tmp2, a2, b2 = _make_pair("conflict2_")
        try:
            (a2 / "u.txt").write_bytes(b"new-version-longer")
            (b2 / "u.txt").write_bytes(b"old")
            sa = (a2 / "u.txt").stat().st_mtime
            os.utime(b2 / "u.txt", (sa - 100, sa - 100))
            engine2 = SyncEngine()
            engine2.sync_two_way(str(a2), str(b2))
            check("较新的一侧同步到对侧",
                  (b2 / "u.txt").read_bytes() == b"new-version-longer",
                  (b2 / "u.txt").read_bytes())
            copies = [p for p in b2.iterdir() if CONFLICT_SUFFIX in p.name]
            check("被覆盖的旧版留有副本", len(copies) == 1,
                  sorted(p.name for p in b2.iterdir()))
            check("副本内容是旧版",
                  copies and copies[0].read_bytes() == b"old",
                  copies[0].read_bytes() if copies else None)
        finally:
            shutil.rmtree(tmp2, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_two_way_scan_error_aborts():
    section("双向同步扫描有错误时中止（不互相复制）")
    tmp, a, b = _make_pair()
    try:
        _tree(a, {"only_a.txt": b"a"})
        _tree(b, {"only_b.txt": b"b"})
        engine = SyncEngine()
        original = engine._scan_files

        def fake_scan(root_dir, ignore_patterns=None, compute_hash=False):
            files, errors = original(root_dir, ignore_patterns, compute_hash)
            return files, errors + 1

        engine._scan_files = fake_scan
        ok = engine.sync_two_way(str(a), str(b))
        check("双向同步返回失败", ok is False, ok)
        check("A 侧没有被写入", not (a / "only_b.txt").exists(),
              sorted(p.name for p in a.iterdir()))
        check("B 侧没有被写入", not (b / "only_a.txt").exists(),
              sorted(p.name for p in b.iterdir()))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_stop_logs_before_shutdown():
    section("stop() 先记日志再关门（P3）")
    tmp, a, _b = _make_pair()
    try:
        engine = SyncEngine()
        logged = []
        engine.set_log_callback(logged.append)
        engine.stop()
        check("停止日志被记录", any("已停止" in line for line in logged), logged)
        engine._log_message("after stop")
        check("停止后不再记录新日志",
              not any("after stop" in line for line in logged), logged)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_single_failure_does_not_drop_batch():
    section("单条失败不整批丢弃（P3）")
    tmp, a, b = _make_pair()
    try:
        _tree(a, {"good1.txt": b"1", "good2.txt": b"2", "good3.txt": b"3"})
        # 在目标侧造一个同名目录占位，让这个文件的复制必然失败
        (b / "good2.txt").mkdir()
        engine = SyncEngine()
        ok = engine.sync_one_way(str(a), str(b))
        check("有失败项时返回 False", ok is False, ok)
        check("其它文件照常复制完成",
              (b / "good1.txt").read_bytes() == b"1" and (b / "good3.txt").read_bytes() == b"3",
              sorted(p.name for p in b.iterdir()))
        check("失败被单独记录",
              any("已跳过该文件" in line for line in engine.get_log()),
              engine.get_log()[-4:])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_folder_sizes_skip_bad_entry():
    section("calculate_folder_sizes 单条失败只跳过（P3）")
    tmp, a, _b = _make_pair()
    try:
        _tree(a, {"d1/a.txt": b"1", "d1/b.txt": b"22", "d2/c.txt": b"333"})
        (a / "d3").mkdir()
        engine = SyncEngine()
        rows = engine.calculate_folder_sizes(str(a))
        names = {row["name"] for row in rows}
        check("正常目录都统计到", {"A", "d1", "d2", "d3"} <= names, names)
        check("大小统计正确",
              any(row["path"].endswith("d1") and row["size"] == 3 for row in rows),
              [(r["name"], r["size"]) for r in rows])
        check("空目录也在结果里",
              any(row["name"] == "d3" and row["file_count"] == 0 for row in rows),
              [(r["name"], r["file_count"]) for r in rows])

        # 单个 getmtime 失败不应清空整次结果。
        # 只替换本模块（file_sync）的 os 名，不能动 os.path 这个全局模块，
        # 否则 unittest/tempfile 等处于断点中的代码会一起崩。
        import file_sync as fs_mod
        original_getmtime = os.path.getmtime
        real_os = fs_mod.os
        flaky_os = types.SimpleNamespace(
            **{k: getattr(real_os, k) for k in dir(real_os) if not k.startswith("__")}
        )
        flaky_path = types.SimpleNamespace(
            **{k: getattr(real_os.path, k) for k in dir(real_os.path) if not k.startswith("__")}
        )
        flaky_path.getmtime = _flaky_getmtime(original_getmtime)
        flaky_os.path = flaky_path
        try:
            fs_mod.os = flaky_os
            rows2 = engine.calculate_folder_sizes(str(a))
        finally:
            fs_mod.os = real_os
        names2 = {row["name"] for row in rows2}
        check("出错的目录被跳过", "d2" not in names2, names2)
        check("其余目录仍然返回", len(rows2) >= 2, names2)

        # 目录不存在时返回空列表而非崩溃
        check("不存在目录返回空列表", engine.calculate_folder_sizes(str(tmp / "NO")) == [])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_compare_directories_still_works():
    section("compare_directories 契约不变（_scan_files 返回二元组后）")
    tmp, a, b = _make_pair()
    try:
        _tree(a, {"same.txt": b"hello", "only_a.txt": b"aaa", "diff.txt": b"1111"})
        _tree(b, {"same.txt": b"hello", "only_b.txt": b"bbb", "diff.txt": b"222222"})
        st = (a / "same.txt").stat()
        os.utime(b / "same.txt", (st.st_atime, st.st_mtime))

        engine = SyncEngine()
        status = {rel: s for rel, s, _pa, _pb in engine.compare_directories(str(a), str(b))}
        check("识别仅 A 存在", status.get("only_a.txt") == "only_a", status)
        check("识别仅 B 存在", status.get("only_b.txt") == "only_b", status)
        # 默认模式只比 size+mtime；大小不同必然判 different，
        # 同大小同时间的内容差异交给 compute_hash=True（与既有测试的约定一致）
        check("识别内容不同", status.get("diff.txt") == "different", status)
        check("识别相同", status.get("same.txt") == "same", status)

        hashed = {rel: s for rel, s, _pa, _pb in
                  engine.compare_directories(str(a), str(b), compute_hash=True)}
        check("哈希模式识别内容差异", hashed.get("diff.txt") == "different", hashed)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ====================== 执行 ======================
test_missing_source_does_not_delete()
test_missing_dest_is_created_by_copy_but_validated()
test_scan_errors_block_delete()
test_scan_errors_clean_run_still_deletes()
test_unreadable_source_file_counted_as_error()
test_scan_missing_dir_reports_error()
test_copy_file_failure_keeps_original()
test_copy_file_no_overwrite_keeps_content()
test_binary_compare_blockwise()
test_text_encoding_fallback()
test_text_diff_too_large()
test_compare_trees_progress_and_cancel()
test_mtime_tolerance()
test_two_way_conflict_copy()
test_two_way_scan_error_aborts()
test_stop_logs_before_shutdown()
test_single_failure_does_not_drop_batch()
test_folder_sizes_skip_bad_entry()
test_compare_directories_still_works()

print(f"\n{'=' * 50}")
print(f"通过: {PASS}    失败: {FAIL}")
if ERRORS:
    print("\n失败详情:")
    for e in ERRORS:
        print(f"  - {e}")
print("=" * 50)

sys.exit(0 if FAIL == 0 else 1)