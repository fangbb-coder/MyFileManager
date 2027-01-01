"""可注入假 core / 假 Tk 的界面逻辑用例(不启动 mainloop)。

目录名刻意用 `ui_tests` 而不是 `ui`:产品包也叫 `ui`,同名包在
`python -m unittest discover -s tests`(top_level_dir=tests)时既会遮蔽产品
`ui` 包,又会让 `python tests/<本目录>/…` 之外的表层用例先 import 到产品 `ui`,
使本包自身的 `ui.test_*` 无法解析。改名后两种调用都能跑。

`tests/static/test_engine_import.py` 里的包名门禁会拦住重新引入同名的改动。
"""
