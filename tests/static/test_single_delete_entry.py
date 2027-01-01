"""静态门禁:全仓库只允许存在一个删除入口(标准 §1.1)。

做法:扫源码 AST,凡是 `os.remove` / `os.unlink` / `Path.unlink` /
`os.rmdir` / `shutil.rmtree` / `SHFileOperationW` 这类删除调用,
只要不在 `cleaner.py` 的入口原语白名单里,用例直接失败。

这条检查本身就是「唯一入口」的验收手段:
删掉入口、或在业务代码里偷偷写回 `unlink()`,这里先红。
"""

from __future__ import annotations

import ast
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# 扫描范围:生产代码(不含 _archive 历史源码、tests 自身、打包产物)
# 批次 4 engine 拆分后,删除原语落在 engine/ 下,扫描范围必须同步覆盖,
# 否则这条门禁会因为「找不到删除调用」而静默失效。
PRODUCTION_DIRS = ("engine", "ui")
PRODUCTION_FILES = (
    "cleaner.py", "bench_dup.py", "fm_utils.py", "file_sync.py",
    "dir_compare.py", "machine_profile.py",
)

# 根级 .py 里明确不属于生产代码的文件(新增此类脚本时登记在此并注明用途,
# 否则 test_root_scripts_are_all_scanned 会失败 —— 漏登记的脚本等于门禁漏检)。
NON_PRODUCTION_FILES: tuple[str, ...] = ()

# 删除入口内部的原语白名单:(文件, 所在函数, 被调用的方法名)
ENTRY_PRIMITIVES = {
    ("engine/fs_ops.py", "safe_remove_file", "unlink"),
    ("engine/fs_ops.py", "atomic_copy", "remove"),     # 只清理自己写的临时文件
    ("engine/fs_ops.py", "_delete_collected", "rmdir"),
    ("engine/fs_ops.py", "_delete_collected", "rmtree"),
    ("engine/fs_ops.py", "safe_remove_dir", "rmtree"),
    ("engine/fs_ops.py", "_prune_empty_dirs", "rmdir"),
    ("engine/winapi.py", "move_to_recycle_bin", "SHFileOperationW"),
    ("engine/winapi.py", "move_to_recycle_bin_batch", "SHFileOperationW"),
}

DELETING_ATTRS = {"unlink", "remove", "rmdir", "rmtree", "SHFileOperationW"}


def _iter_python_files():
    for name in PRODUCTION_FILES:
        path = REPO_ROOT / name
        if path.exists():
            yield path
    for folder in PRODUCTION_DIRS:
        for path in sorted((REPO_ROOT / folder).rglob("*.py")):
            yield path


class _DeletionVisitor(ast.NodeVisitor):
    """记录每次删除调用及其所在函数。"""

    def __init__(self, relpath: str):
        self.relpath = relpath
        self.stack = []
        self.calls = []          # [(函数调用链, 方法名, 行号)]

    def visit_FunctionDef(self, node):
        self.stack.append(node.name)
        self.generic_visit(node)
        self.stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node):
        func = node.func
        attr = None
        if isinstance(func, ast.Attribute):
            attr = func.attr
        elif isinstance(func, ast.Name):
            attr = func.id
        if attr in DELETING_ATTRS:
            self.calls.append((tuple(self.stack) or ("<module>",), attr, node.lineno))
        self.generic_visit(node)


class SingleDeleteEntryGate(unittest.TestCase):
    """入口外出现删除调用 → 失败。"""

    def test_no_delete_outside_entry(self):
        offenders = []
        for path in _iter_python_files():
            relpath = path.relative_to(REPO_ROOT).as_posix()
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            visitor = _DeletionVisitor(relpath)
            visitor.visit(tree)
            for chain, attr, lineno in visitor.calls:
                # 白名单按「文件 + 调用链任意一层 + 方法名」匹配:
                # 同名函数出现在别处不会被放行,内嵌 helper 也能覆盖。
                if any((relpath, func, attr) in ENTRY_PRIMITIVES for func in chain):
                    continue
                offenders.append(f"{relpath}:{lineno} {'>'.join(chain)}.{attr}")
        self.assertEqual(
            [], offenders,
            "删除入口之外出现了删除调用(标准 §1.1):\n  "
            + "\n  ".join(offenders),
        )

    def test_fm_utils_has_no_delete_api(self):
        """fm_utils 不允许再提供第二套删除实现。"""
        import fm_utils

        for name in ("delete_file", "delete_directory"):
            self.assertFalse(
                hasattr(fm_utils, name),
                f"fm_utils.{name} 必须删除(标准 §1.1 禁止第二套删除实现)",
            )

    def test_business_callers_use_entry(self):
        """业务调用方必须调统一入口,不得直连回收站 API。"""
        expectations = {
            "ui/pages/find_same.py": ("delete_paths",),
            "ui/pages/folder_sync.py": ("delete_path", "delete_paths"),
            "ui/pages/settings.py": ("set_delete_mode",),
            "ui/pages/overview.py": ("get_delete_mode",),
            "file_sync.py": ("delete_path",),
        }
        for relpath, must_have in expectations.items():
            source = (REPO_ROOT / relpath).read_text(encoding="utf-8")
            for token in must_have:
                self.assertIn(token, source, f"{relpath} 未接入统一入口 {token}")
            self.assertNotIn("move_to_recycle_bin(", source,
                             f"{relpath} 仍直连回收站 API")
            self.assertNotIn("os.remove(", source, f"{relpath} 仍有入口外删除")

    def test_root_scripts_are_all_scanned(self):
        """根级 .py 必须全部纳入扫描范围(复核 §4.2:bench_dup.py 曾漏检)。"""
        root_scripts = {path.name for path in REPO_ROOT.glob("*.py")}
        covered = set(PRODUCTION_FILES) | set(NON_PRODUCTION_FILES)
        missing = sorted(root_scripts - covered)
        self.assertEqual(
            [], missing,
            "根级脚本未纳入删除门禁扫描范围(漏登记 = 漏检):"
            f"{missing}。生产脚本请加进 PRODUCTION_FILES,"
            "非生产脚本请加进 NON_PRODUCTION_FILES 并注明用途",
        )

    def test_dist_is_not_tracked(self):
        """E3:打包产物不得入库(dist/ 只随 Release 交付)。

        无 `.git`(源码 zip / `git archive` 导出)时不能直接跳过:改为按
        `.gitignore` 是否忽略 dist 产物 + `dist/` 是否只有声明过的交付物来判定,
        否则这条边界断言在分发包里等于不存在。
        """
        try:
            out = subprocess.run(
                ["git", "ls-files", "dist/"], cwd=str(REPO_ROOT),
                capture_output=True, text=True, timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            out = None
        if out is not None and out.returncode == 0:
            tracked = [line for line in out.stdout.splitlines() if line.strip()]
            self.assertEqual([], tracked,
                             "dist/ 不允许纳入版本库:\n  " + "\n  ".join(tracked))
            return

        # 无 git 可用:退化为文件级判定(.gitignore 必须忽略 dist 产物;
        # dist/ 里不允许出现源码,只允许 .gitkeep / Release 交付的产物说明)
        gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertRegex(
            gitignore, r"(?m)^!?dist/",
            "无 git 时无法查索引,.gitignore 必须显式声明 dist/ 边界",
        )
        dist_dir = REPO_ROOT / "dist"
        if dist_dir.is_dir():
            stray = sorted(
                path.name for path in dist_dir.iterdir()
                if path.suffix in (".py", ".pyc")
            )
            self.assertEqual([], stray,
                             f"dist/ 里不允许出现源码文件: {stray}")

    def test_entry_api_present(self):
        """标准 §1.1 要求的数据结构与两个函数必须存在。"""
        import cleaner

        for name in ("DeletePolicy", "DeleteResult", "DeleteContext",
                     "delete_one", "delete_many"):
            self.assertTrue(hasattr(cleaner, name), f"缺少 {name}")
        self.assertEqual("recycle", cleaner.DeletePolicy.RECYCLE.value)
        self.assertEqual("purge", cleaner.DeletePolicy.PURGE.value)
        fields = cleaner.DeleteResult.__dataclass_fields__
        for name in ("path", "ok", "method", "freed", "reason"):
            self.assertIn(name, fields, f"DeleteResult 缺字段 {name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
