"""纯引擎逻辑用例(无 tkinter / 无 Win32 依赖,Linux CI 必跑)。

目录名刻意用 `engine_tests` 而不是 `engine`:产品包也叫 `engine`,同名包在
`python -m unittest discover -s tests`(top_level_dir=tests,测试目录排在
sys.path 最前)时会遮蔽产品包,导致 `import cleaner` 报
`No module named 'engine.targets'`。改名后两种调用都能跑:

    python -m unittest discover -s tests -t .
    python -m unittest discover -s tests
"""
