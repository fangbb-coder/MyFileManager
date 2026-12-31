"""engine 包导入契约测试(审查报告 P1-5 回归)

用法: py tests/test_engine_import.py
  或  py -m unittest tests.test_engine_import -v

断言:
  1) `import engine` 在**完全屏蔽 tkinter** 的解释器里也能成功;
  2) engine/**/*.py 静态不含任何 tkinter 导入,且模块级不执行 ctypes.windll;
  3) 公开符号齐全、CLEAN_TARGETS 数量与 cleaner.py 一致(若 cleaner 可导);
  4) Scanner / Cleaner / Analyzer 可实例化并能跑通一个 tmp 目录的清理。

第 1 条在**子进程**里执行,用 `sys.modules["tkinter"] = None` 让任何
`import tkinter` 直接抛 ImportError —— 这比「本机恰好没装 tkinter」更严格。
"""
import ast
import subprocess
import sys
import tempfile
import shutil
from pathlib import Path
from unittest import mock

import unittest

ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = ROOT / "engine"
sys.path.insert(0, str(ROOT))

TK_MODULES = ("tkinter", "_tkinter", "tkinter.ttk", "tkinter.messagebox",
              "tkinter.scrolledtext", "tkinter.filedialog")


def _engine_files():
    return sorted(ENGINE_DIR.rglob("*.py"))


# ===================== 1. 无 tkinter 也能 import =====================

class TestImportWithoutTkinter(unittest.TestCase):
    def test_engine_imports_with_tkinter_blocked(self):
        """子进程里屏蔽 tkinter 后 `import engine` 必须成功。"""
        code = (
            "import sys\n"
            "sys.modules['tkinter'] = None\n"
            "sys.modules['_tkinter'] = None\n"
            "import engine\n"
            "print(len(engine.CLEAN_TARGETS))\n"
        )
        r = subprocess.run(
            [sys.executable, "-c", code], cwd=str(ROOT),
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(
            r.returncode, 0,
            f"屏蔽 tkinter 后 import engine 失败(引擎层混入了 GUI 依赖):\n"
            f"{r.stdout}\n{r.stderr}",
        )
        self.assertEqual(r.stdout.strip().isdigit(), True, r.stdout)

    def test_engine_symbols_usable_without_tkinter(self):
        """实例化三个引擎类同样不需要 tkinter。"""
        code = (
            "import sys\n"
            "sys.modules['tkinter'] = None\n"
            "sys.modules['_tkinter'] = None\n"
            "import engine\n"
            "s = engine.Scanner(log_callback=lambda *a: None)\n"
            "c = engine.Cleaner(whitelist=None)\n"
            "a = engine.Analyzer(log_callback=lambda *a: None)\n"
            "assert s.results == {} and c.whitelist is None\n"
            "assert callable(a.find_duplicates)\n"
            "print('ok')\n"
        )
        r = subprocess.run(
            [sys.executable, "-c", code], cwd=str(ROOT),
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(r.returncode, 0, f"{r.stdout}\n{r.stderr}")
        self.assertEqual(r.stdout.strip(), "ok")


# ===================== 2. 静态扫描 =====================

class TestEngineSourcesStayGuiFree(unittest.TestCase):
    def test_no_tkinter_import_in_engine(self):
        """AST 扫描 engine/**/*.py:不允许出现 tkinter 相关 import。"""
        offenders = []
        for path in _engine_files():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] in ("tkinter", "_tkinter"):
                            offenders.append((path.name, node.lineno, alias.name))
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod.split(".")[0] in ("tkinter", "_tkinter"):
                        offenders.append((path.name, node.lineno, mod))
        self.assertEqual(offenders, [], f"engine 层混入 tkinter 导入: {offenders}")

    def test_no_module_level_windll(self):
        """ctypes.windll 只能出现在函数体里,不能模块级执行(否则 Linux/CI import 即崩)。"""
        offenders = []
        for path in _engine_files():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            module_level = []
            for node in tree.body:
                # 模块级语句只看顶层:函数/类体内部不算
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                module_level.extend(ast.walk(node))
            for node in module_level:
                if isinstance(node, ast.Attribute) and node.attr == "windll":
                    offenders.append((path.name, getattr(node, "lineno", "?")))
        self.assertEqual(offenders, [], f"模块级 ctypes.windll 调用: {offenders}")

    def test_engine_package_layout(self):
        """文档里承诺的模块划分必须真实存在。"""
        expected = {
            "targets.py", "disk.py", "fs_ops.py", "winapi.py", "scanner.py",
            "cleaner.py", "analyzer.py", "cli.py", "session.py",
            "constants.py", "profile.py", "__init__.py",
        }
        actual = {p.name for p in _engine_files()}
        self.assertEqual(expected - actual, set(), "engine 缺模块")
        self.assertNotIn("ui", actual)


# ===================== 3. 公开符号契约 =====================

class TestEnginePublicSurface(unittest.TestCase):
    def setUp(self):
        import engine
        self.engine = engine

    def test_clean_targets_count(self):
        """CLEAN_TARGETS 必须在 engine 里就有(模块加载即校验)。"""
        targets = self.engine.CLEAN_TARGETS
        self.assertGreater(len(targets), 50)
        self.assertEqual(len(targets), len(self.engine._ALL_SPECS))
        self.assertTrue(self.engine.all_targets_valid(targets))
        ids = [t.id for t in targets]
        self.assertEqual(len(ids), len(set(ids)), "CLEAN_TARGETS 有重复 id")

    def test_core_symbols_present(self):
        for name in ("CLEAN_TARGETS", "Scanner", "Cleaner", "Analyzer",
                     "Level", "Kind", "CleanTarget", "AllowedCommand",
                     "build_allowed_command", "MACHINE_TARGET_IDS", "APP_NAME",
                     "human_size", "get_disk_usage", "run_headless", "run_cli",
                     "prepare_session"):
            self.assertTrue(hasattr(self.engine, name), f"engine 缺公开符号 {name}")

    def test_enum_and_validation_semantics(self):
        Level, Kind = self.engine.Level, self.engine.Kind
        self.assertEqual(Level.SAFE, "safe")
        self.assertEqual(Kind.FILES, "files")
        with self.assertRaises(ValueError):
            self.engine.CleanTarget(id="x", name="x", level="bogus", desc="")
        t = self.engine.CLEAN_TARGETS[0]
        self.assertEqual(t["id"], t.id)
        self.assertIn("id", t)

    def test_counts_match_legacy_cleaner(self):
        """能导入 cleaner.py 时(有 tkinter 的桌面环境),两边目标表必须一致。"""
        try:
            import cleaner  # noqa: F401
        except Exception as e:                       # 无 tkinter / 无 GUI 环境
            self.skipTest(f"cleaner.py 不可导入,跳过对照: {e}")
        self.assertEqual(
            [t.id for t in cleaner.CLEAN_TARGETS],
            [t.id for t in self.engine.CLEAN_TARGETS],
            "engine 与 cleaner 的清理项目标表不一致",
        )


# ===================== 4. 引擎可实例化并跑通 =====================

class TestEngineFunctional(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="engine_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_scanner_and_cleaner_roundtrip(self):
        import engine
        d = Path(self.tmp)
        (d / "keep.env").write_bytes(b"x" * 100)
        (d / "del.tmp").write_bytes(b"x" * 100)
        (d / "del2.tmp").write_bytes(b"x" * 100)

        target = {"id": "t", "name": "t", "paths": [str(d)],
                  "level": "safe", "desc": "t"}

        scanner = engine.Scanner(log_callback=lambda *a, **kw: None)
        scanned = scanner.scan_target(target)
        self.assertEqual(scanned["size"], 300)
        self.assertEqual(scanned["files"], 3)

        cleaner = engine.Cleaner(
            log_callback=lambda *a, **kw: None,
            whitelist={"extensions": [".env"], "path_prefixes": []},
        )
        result = cleaner.clean_target(target)
        self.assertEqual(result["removed"], 2)
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(result["errors"], 0)
        self.assertTrue((d / "keep.env").exists())

    def test_analyzer_finds_duplicates(self):
        import engine
        d = Path(self.tmp)
        for i in range(3):
            (d / f"same_{i}.bin").write_bytes(b"z" * 1024 * 1024)
        (d / "other.bin").write_bytes(b"q" * 1024 * 1024)
        analyzer = engine.Analyzer(log_callback=lambda *a, **kw: None)
        groups = analyzer.find_duplicates(str(d), min_size=512 * 1024, max_depth=3)
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]), 3)

    def test_session_skeleton(self):
        import engine
        info = engine.prepare_session(
            list(engine.CLEAN_TARGETS), whitelist={"extensions": [], "path_prefixes": []},
        )
        self.assertEqual(info["whitelist"]["extensions"], [])
        self.assertIn("targets", info)
        self.assertIn("policy", info)
        self.assertIn("notes", info)


# ===================== 5. 与 cleaner / 档案 的一致性(防「两套映射」) =====================

class TestProfileExpansionParity(unittest.TestCase):
    """引擎不维护第二份占位符映射 —— 展开结果必须与档案侧完全一致。

    审查报告 P0-2 的教训是「两套映射在漂」:engine 若自己再映射一遍 %ROAMING%,
    档案改了之后两边就会给出不同路径,保护规则随之失效。这里把「一致」钉成测试。
    """

    def test_engine_paths_match_profile_expand(self):
        import engine
        from engine.profile import _mp
        for target in engine.CLEAN_TARGETS:
            for attr in ("paths", "roots", "scan_roots"):
                for raw in (target.get(attr) or []):
                    expanded = _mp.expand(raw)
                    self.assertNotIn(
                        "%", expanded,
                        f"{target.id}.{attr} 展开后仍残留占位符: {raw!r} -> {expanded!r}"
                        f"(档案侧 expand 未覆盖该别名)",
                    )

    def test_profile_reports_no_residue(self):
        """档案自检:validate_profile() 必须报告 0 残留(档案存在时)。"""
        from engine.profile import _mp
        if not hasattr(_mp, "validate_profile"):
            self.skipTest("machine_profile 没有 validate_profile(旧版档案)")
        report = _mp.validate_profile()
        self.assertTrue(report.get("ok"), f"档案占位符残留未清零: {report}")

    def test_engine_targets_match_cleaner_paths(self):
        """engine 与 cleaner.py 的展开后 paths 必须逐项相等。"""
        try:
            import cleaner
            import engine
        except Exception as e:
            self.skipTest(f"cleaner.py 不可导入: {e}")
        self.assertEqual(
            [[str(p) for p in t.paths] for t in cleaner.CLEAN_TARGETS],
            [[str(p) for p in t.paths] for t in engine.CLEAN_TARGETS],
            "engine 与 cleaner 的清理项 paths 展开结果不一致",
        )


# ===================== 6. 兼容壳(Lead 落地后生效) =====================

class TestCleanerCompatShell(unittest.TestCase):
    def test_cleaner_reexports_engine_objects(self):
        """cleaner.py 薄壳化后,CLEAN_TARGETS 必须**就是** engine 里那个对象。

        用 `is` 比较而不是 `==`:这样能证明 UI / tests 改到的就是引擎的同一份。
        尚未薄壳化时本用例跳过,不制造假红。
        """
        try:
            import cleaner
            import engine
        except Exception as e:
            self.skipTest(f"cleaner.py 不可导入: {e}")
        if getattr(cleaner, "_ENGINE_BACKED", False) is not True:
            self.skipTest("cleaner.py 尚未薄壳化(等 Lead 落地)")
        self.assertIs(cleaner.CLEAN_TARGETS, engine.CLEAN_TARGETS)
        for name in ("Scanner", "Cleaner", "Analyzer", "Level", "Kind",
                     "CleanTarget", "AllowedCommand"):
            self.assertIs(getattr(cleaner, name), getattr(engine, name),
                          f"cleaner.{name} 不是 engine 里的同一个对象")


if __name__ == "__main__":
    unittest.main(verbosity=2)