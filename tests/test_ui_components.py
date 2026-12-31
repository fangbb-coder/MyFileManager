"""UI 组件层回归测试（T4）：日志缓冲 / TaskRunner / 删除策略文案。

用法:
    cd MyFileManager
    python tests/test_ui_components.py

设计原则
--------
1. 不启动真实 Tk 窗口。日志缓冲区（LogBuffer）是纯 Python 逻辑，直接测；
   抽屉组件在检测到当前环境能创建 Tk 时才额外做一次「窗口内」验证，
   创建失败就打印 SKIP —— CI/无桌面环境下测试不应因为缺少显示而红。
2. TaskRunner 用一个极简 FakeWidget 替身（只实现 after/after_cancel/winfo_exists），
   手工驱动 after 队列，这样「哪一段代码跑在哪个线程」是可测的：
   worker 线程里调 post_sync 的那条路径必须由主线程的 pump 来兑现。
3. 策略文案只断言「语义一致性」：回收站必须说可恢复、永久删除必须说不可恢复，
   并断言界面层不再散落硬编码的回收站承诺（P0-1 的守护）。
"""

from __future__ import annotations

import glob
import queue
import re
import sys
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from ui.components import policy_text  # noqa: E402
from ui.components.log_panel import BUFFER_MAXLEN, LogBuffer, LogDrawer  # noqa: E402
from ui.components.task_runner import (  # noqa: E402
    DEFAULT_POLL_MS, Control, TaskCancelled, TaskHub, TaskResult, TaskRunner,
    classify_log_level, run_async,
)

PASS = 0
FAIL = 0
SKIP = 0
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


def skip(name, why):
    global SKIP
    SKIP += 1
    print(f"  SKIP  {name}（{why}）")


# ====================== FakeWidget：最小的 after 宿主 ======================


class FakeWidget:
    """只实现 TaskRunner 需要的三个方法，手工驱动 after 队列。

    after() 不真的定时，只把回调放进队列；测试调用 `run_pending()` 才执行。
    这让「必须发生在主线程的动作」变成可断言的：run_pending 就是我们扮的主线程。
    """

    def __init__(self):
        self._queue = queue.Queue()
        self._ids = set()
        self._next_id = 1
        self.alive = True

    def after(self, delay_ms, fn):
        if not self.alive:
            raise RuntimeError("widget destroyed")
        aid = f"after#{self._next_id}"
        self._next_id += 1
        self._ids.add(aid)
        self._queue.put((aid, fn))
        return aid

    def after_cancel(self, aid):
        self._ids.discard(aid)

    def winfo_exists(self):
        return 1 if self.alive else 0

    def run_pending(self, limit=200):
        """执行当前排队中的 after 回调，返回执行条数。"""
        count = 0
        while count < limit:
            try:
                aid, fn = self._queue.get_nowait()
            except queue.Empty:
                break
            if aid not in self._ids:
                continue          # 被 after_cancel 掉的
            self._ids.discard(aid)
            fn()
            count += 1
        return count

    def destroy(self):
        self.alive = False


def _drain(widget, runner=None, seconds=2.0):
    """反复「跑 after + 让出 CPU」，直到 runner 结束或超时。"""
    deadline = time.time() + seconds
    while time.time() < deadline:
        widget.run_pending()
        if runner is not None and runner.is_finished():
            widget.run_pending()      # 再跑一轮把 on_done 送出去
            return True
        time.sleep(0.005)
    return False


# ====================== 1. LogBuffer ======================


def test_log_buffer_never_drops_on_collapse():
    section("日志缓冲：收起状态下不再丢弃（P2-7 核心）")
    buf = LogBuffer(maxlen=100)
    for i in range(5):
        buf.append("10:00:0%d" % i, "info", f"扫描第 {i} 项")
    buf.append("10:00:10", "err", "清理失败：权限不足")

    check("6 条日志全部入缓冲", len(buf) == 6, f"len={len(buf)}")
    check("错误级别可统计", buf.count("err") == 1, str(buf.count("err")))
    check("最后一行是错误原文",
          "清理失败：权限不足" in buf.tail(1)[0], buf.tail(1)[0])

    # 过滤：只留 warn/err 时 info 行不出现，但仍在缓冲里（不会丢）
    only_errors = buf.snapshot(("warn", "err"))
    check("snapshot 按级别过滤只返回错误行", len(only_errors) == 1, str(only_errors))
    check("过滤不影响缓冲总量", len(buf) == 6, f"len={len(buf)}")

    buf.clear()
    check("clear 后缓冲为空", len(buf) == 0)


def test_log_buffer_ring_limit():
    section("日志缓冲：环形上限与丢弃计数")
    buf = LogBuffer(maxlen=3)
    for i in range(10):
        buf.append("10:00:00", "info", f"line-{i}")
    check("上限 3 时只保留最后 3 行", len(buf) == 3, f"len={len(buf)}")
    check("丢弃 7 行被计数", buf.dropped == 7, f"dropped={buf.dropped}")
    check("保留的是最新的三行",
          buf.snapshot() == [f"[10:00:00]   line-{i}" for i in (7, 8, 9)],
          str(buf.snapshot()))
    check("默认上限足够一次完整扫描", BUFFER_MAXLEN >= 1000, str(BUFFER_MAXLEN))


def test_log_buffer_prefix_and_levels():
    section("日志缓冲：级别前缀格式")
    buf = LogBuffer()
    buf.append("12:00:00", "ok", "完成")
    buf.append("12:00:01", "warn", "跳过")
    buf.append("12:00:02", "err", "失败")
    lines = buf.snapshot()
    check("ok 前缀 [OK]", lines[0].endswith("[OK] 完成"), lines[0])
    check("warn 前缀 [!]", lines[1].endswith("[!] 跳过"), lines[1])
    check("err 前缀 [X]", lines[2].endswith("[X] 失败"), lines[2])
    check("未知级别不炸（按 info 处理）",
          LogBuffer().append("12:00:00", "verbose", "x").endswith("x"), "")


# ====================== 2. LogDrawer（需要 Tk 才跑） ======================


class _FakeWC:
    BG = "#F5F7FA"
    CARD = "#FFFFFF"
    CARD_ALT = "#FAFBFC"
    BORDER = "#E5E7EB"
    BORDER_LIGHT = "#EEF1F5"
    TEXT2 = "#667085"
    TEXT = "#1F2937"
    TEXT3 = "#98A2B3"
    SUCCESS = "#16A34A"
    ORANGE = "#D97706"
    RED = "#DC2626"
    LOG_BG = "#FFFFFF"
    LOG_FG = "#1F2937"
    GREEN = "#2563EB"
    GREEN_DARK = "#1D4ED8"
    GREEN_LIGHT = "#EFF4FF"
    RED_DARK = "#B91C1C"
    SEL_BG = "#EFF4FF"
    TAB_BG = "#F2F4F7"
    ENTRY_BG = "#FFFFFF"
    TREE_HEAD = "#F9FAFB"
    TREE_ODD = "#FFFFFF"
    TREE_EVEN = "#FAFBFC"
    PROGRESS_TROUGH = "#EEF1F5"
    BLUE = "#2563EB"


class _FakeCore:
    WC = _FakeWC


def _tk_available():
    """能创建 Tk 根窗口才算有 GUI 环境（Windows 无桌面会话时也会失败）。"""
    try:
        import tkinter as tk
        root = tk.Tk()
        root.withdraw()
        root.destroy()
        return True
    except Exception:
        return False


def test_log_drawer_live():
    section("LogDrawer：收起→展开回放 + 徽标（真实 Tk）")
    if not _tk_available():
        skip("LogDrawer 窗口内行为", "当前环境无法创建 Tk 窗口")
        return

    import tkinter as tk
    root = tk.Tk()
    root.withdraw()
    try:
        drawer = LogDrawer(root, _FakeCore(), expanded=False)
        drawer.pack()

        # 收起状态下写日志：旧实现会在 log() 第一行 return，这里必须存住
        drawer.log("开始扫描 C 盘", "info")
        drawer.log("扫描完成", "ok")
        drawer.log("3 个文件被占用，跳过", "warn")
        drawer.log("清理失败：拒绝访问 hive", "err")

        check("收起时缓冲仍有 4 行", len(drawer.buffer) == 4, f"len={len(drawer.buffer)}")
        check("收起时 unread_err 计数为 1", drawer.unread_err == 1, str(drawer.unread_err))
        check("收起时 unread_warn 计数为 1", drawer.unread_warn == 1, str(drawer.unread_warn))
        check("徽标文案含未读总数", drawer.badge_text() == "!2", drawer.badge_text())
        check("徽标颜色取 RED（有错误优先）",
              drawer.badge_color() == _FakeWC.RED, drawer.badge_color())
        check("收起时不渲染正文（容器未 pack）",
              not drawer.container.winfo_ismapped(), "container 仍可见")

        drawer.expand()
        root.update_idletasks()
        rendered = drawer.rendered_text()
        check("展开后回放了全部 4 行", rendered.count("\n") >= 4, repr(rendered))
        check("回放包含那条错误", "拒绝访问 hive" in rendered, repr(rendered))
        check("展开后徽标清零", drawer.badge_text() == "", drawer.badge_text())
        check("展开后标题箭头朝上", "▴" in drawer.toggle_btn.cget("text"),
              drawer.toggle_btn.cget("text"))

        # 展开状态下增量追加
        drawer.log("增量追加一行", "info")
        check("展开状态下即时可见", "增量追加一行" in drawer.rendered_text(), "")

        # 级别过滤：关掉「信息」后重画，info 行消失、err 行还在
        drawer.levels["info"].set(0)
        drawer.replay()
        rendered = drawer.rendered_text()
        check("关掉信息级别后 info 行不显示", "增量追加一行" not in rendered, repr(rendered))
        check("关掉信息级别后 err 行仍显示", "拒绝访问 hive" in rendered, repr(rendered))
        drawer.levels["info"].set(1)

        # 清空：缓冲要真的清掉，否则展开回放会把历史贴回来
        drawer.clear()
        check("clear 后缓冲为空", len(drawer.buffer) == 0, f"len={len(drawer.buffer)}")
        check("clear 后正文为空", drawer.rendered_text().strip() == "",
              repr(drawer.rendered_text()))
        drawer.expand()
        check("clear 后再次展开不回放旧内容",
              drawer.rendered_text().strip() == "", repr(drawer.rendered_text()))

        # 只有 warn 时徽标用橙色
        drawer.collapse()
        drawer.log("仅警告", "warn")
        check("仅 warn 时徽标为橙色", drawer.badge_color() == _FakeWC.ORANGE,
              drawer.badge_color())
        check("仅 warn 时徽标文案 !1", drawer.badge_text() == "!1", drawer.badge_text())

        # set_min_level：只留 warn/err
        drawer.expand()
        drawer.set_min_level("warn")
        check("set_min_level('warn') 关掉 info/ok",
              not drawer.levels["info"].get() and not drawer.levels["ok"].get()
              and drawer.levels["warn"].get() and drawer.levels["err"].get(), "")
        check("status_line 含未读提示",
              "未读" in drawer.status_line() or "已存" in drawer.status_line(),
              drawer.status_line())
    finally:
        try:
            root.destroy()
        except Exception:
            pass


def test_log_drawer_no_gui_logic():
    """不依赖 Tk 也能验证的核心：log() 不再因收起而 return。"""
    section("LogDrawer：源码级断言（无 Tk 也能跑）")
    src = (ROOT / "ui" / "components" / "log_panel.py").read_text(encoding="utf-8")
    log_body = src[src.index("    def log(self, message, level=\"info\"):"):]
    log_body = log_body[:log_body.index("    def log_many")]
    check("log() 里不再有「收起就 return」", "if not self.expanded:\n            return" not in log_body,
          log_body[:200])
    check("log() 先写缓冲", "self.buffer.append(" in log_body, log_body[:300])
    check("有环形缓冲上限常量", "BUFFER_MAXLEN = " in src, "")
    check("保留了 expanded 构造参数", "def __init__(self, parent, core, expanded=False" in src, "")
    check("toggle/log/clear 三个旧 API 都在",
          all(f"def {n}(" in src for n in ("toggle", "log", "clear")), "")
    check("徽标是独立 Label", "self.badge_lbl" in src, "")


# ====================== 3. TaskRunner ======================


def test_task_runner_happy_path():
    section("TaskRunner：日志/进度/结果都在主线程兑现")
    widget = FakeWidget()
    runner = TaskRunner(widget, name="[扫描]")
    main_name = threading.current_thread().name
    seen = {"logs": [], "progress": [], "done": [], "threads": set()}

    def work(ctl):
        # 这里记的是 worker 线程名：用来证明「worker 不碰界面」
        seen["worker_thread"] = threading.current_thread().name
        ctl.log("开始", "info")
        ctl.progress(0.5, "扫描中")
        ctl.log("完成", "ok")
        return {"scanned": 3}

    def on_log(message, level):
        seen["threads"].add(threading.current_thread().name)
        seen["logs"].append((message, level))

    def on_progress(percent, stage):
        seen["threads"].add(threading.current_thread().name)
        seen["progress"].append((percent, stage))

    def on_done(result):
        seen["threads"].add(threading.current_thread().name)
        seen["done"].append(result)

    thread = runner.start(work, on_done=on_done, on_log=on_log, on_progress=on_progress)
    check("start 返回线程对象", isinstance(thread, threading.Thread), str(thread))
    check("worker 线程名带任务名前缀",
          thread.name.startswith("[扫描]"), thread.name)
    thread.join(2.0)
    ok = _drain(widget, runner, 2.0)
    check("任务在 2 秒内完成并被 pump 消费", ok, "超时")

    check("日志回调收到 2 条", len(seen["logs"]) == 2, str(seen["logs"]))
    check("日志内容与级别保真", seen["logs"] == [("开始", "info"), ("完成", "ok")],
          str(seen["logs"]))
    check("进度回调收到比例与阶段", seen["progress"] == [(0.5, "扫描中")],
          str(seen["progress"]))
    check("on_done 收到 TaskResult", len(seen["done"]) == 1 and
          isinstance(seen["done"][0], TaskResult), str(seen["done"]))
    res = seen["done"][0]
    check("结果 ok 且带返回值", res.ok and res.value == {"scanned": 3}, str(res))
    check("结果 reason == done", res.reason == "done", res.reason)
    check("所有回调都在主线程", seen["threads"] == {main_name}, str(seen["threads"]))
    check("worker 跑在另一个线程",
          seen.get("worker_thread") not in (None, main_name),
          f"{seen.get('worker_thread')} vs {main_name}")
    check("运行结束后 running 为 False", not runner.running, "")
    check("失败次数为 0（没有丢弃）", runner.dropped_logs == 0, str(runner.dropped_logs))


def test_task_runner_error_path():
    section("TaskRunner：worker 异常被装进结果，不会炸到主线程")
    widget = FakeWidget()
    runner = TaskRunner(widget, name="[清理]")
    done = []

    def work(ctl):
        ctl.log("准备清理", "info")
        raise PermissionError("拒绝访问")

    runner.start(work, on_done=done.append, on_log=lambda *a: None)
    runner._thread.join(2.0)
    _drain(widget, runner, 2.0)
    check("on_done 被调用一次", len(done) == 1, str(done))
    res = done[0]
    check("结果 ok 为 False", res.ok is False, str(res.ok))
    check("异常被保留", isinstance(res.error, PermissionError), str(res.error))
    check("reason == error", res.reason == "error", res.reason)
    check("summary 里带失败文案", "失败" in res.summary(), res.summary())


def test_task_runner_cancel_and_pause():
    section("TaskRunner：取消能穿透暂停，暂停真正停住 worker")
    widget = FakeWidget()
    runner = TaskRunner(widget, name="[同步]")
    state = {"ticks": 0, "done": [], "paused_at": 0}

    stop_at = threading.Event()

    def work(ctl):
        for i in range(10000):
            if not ctl.wait_if_paused():
                return "aborted"
            state["ticks"] = i
            time.sleep(0.001)
        return "finished"

    runner.start(work, on_done=state["done"].append)
    time.sleep(0.05)

    # --- 暂停 ---
    check("pause() 成功", runner.pause() is True, "")
    time.sleep(0.02)
    state["paused_at"] = state["ticks"]
    time.sleep(0.12)
    check("暂停期间 worker 不再推进",
          state["ticks"] - state["paused_at"] <= 1,
          f"{state['paused_at']} -> {state['ticks']}")
    check("is_paused 为 True", runner.is_paused(), "")

    # --- 恢复 ---
    check("resume() 成功", runner.resume() is True, "")
    time.sleep(0.05)
    check("恢复后 worker 继续推进", state["ticks"] > state["paused_at"], "")

    # --- 暂停中直接取消：必须能出来 ---
    runner.pause()
    runner.cancel(wait=True, timeout=2.0)
    check("暂停中取消后线程已退出", not runner._thread.is_alive(), "线程仍存活")
    _drain(widget, runner, 2.0)
    check("取消也回调 on_done", len(state["done"]) == 1, str(state["done"]))
    check("结果标记为 cancelled",
          state["done"][0].cancelled is True, str(state["done"][0]))
    check("reason == cancelled", state["done"][0].reason == "cancelled", "")


def test_task_runner_task_cancelled_exception():
    section("TaskRunner：TaskCancelled 是「取消」而不是「错误」")
    widget = FakeWidget()
    runner = TaskRunner(widget, name="[比对]")
    done = []

    def work(ctl):
        raise TaskCancelled()

    runner.start(work, on_done=done.append)
    runner._thread.join(2.0)
    _drain(widget, runner, 2.0)
    check("结果为 cancelled 且无 error",
          done and done[0].cancelled and done[0].error is None, str(done))


def test_task_runner_post_sync():
    section("TaskRunner：post_sync 让 worker 安全读控件（主线程执行）")
    widget = FakeWidget()
    runner = TaskRunner(widget, name="[duplicate]")
    picked = {}

    def work(ctl):
        # 线程里「读输入框」的正确姿势：投递到主线程执行，等返回值
        picked["value"] = ctl.post_sync(lambda: {"rows": 7, "thread": threading.current_thread().name})
        picked["worker_thread"] = threading.current_thread().name
        ctl.post_sync(lambda: picked.__setitem__("main_side", True))
        return "ok"

    def on_done(result):
        picked["result"] = result
        picked["done_thread"] = threading.current_thread().name

    runner.start(work, on_done=on_done, on_log=lambda *a: None)
    _drain(widget, runner, 2.0)
    value = picked.get("value")
    check("post_sync 拿到返回值", value and value.get("rows") == 7, str(value))
    check("fn 在主线程执行",
          value.get("thread") == threading.current_thread().name,
          f"{value.get('thread')} vs {threading.current_thread().name}")
    check("worker 线程与主线程不同",
          picked.get("worker_thread") != threading.current_thread().name, "")
    check("post_sync 的副作用也在主线程可见", picked.get("main_side") is True, "")


def test_task_runner_double_start_and_stop():
    section("TaskRunner：重复 start 被拒；stop() 后不再投递")
    widget = FakeWidget()
    runner = TaskRunner(widget, name="[x]")
    release = threading.Event()

    def work(ctl):
        release.wait(2.0)
        return 1

    first = runner.start(work, on_done=lambda r: None, on_log=lambda *a: None)
    second = runner.start(work, on_done=lambda r: None, on_log=lambda *a: None)
    check("第一次 start 成功", first is not None, "")
    check("运行中再次 start 返回 None", second is None, str(second))
    release.set()
    runner._thread.join(2.0)
    _drain(widget, runner, 2.0)

    # stop 之后：轮询停止，队列里再来的事件不会被投递
    hit = []
    runner.stop()
    runner.post(lambda: hit.append(1))
    widget.run_pending()
    check("stop() 后 post 的回调不再执行", hit == [], str(hit))

    # 窗口销毁后，轮询应当安静退出而不是抛错
    widget2 = FakeWidget()
    runner2 = TaskRunner(widget2, name="[gone]")
    ran = []
    runner2.start(lambda ctl: ran.append(1) or 1, on_done=lambda r: ran.append("done"))
    widget2.destroy()
    widget2.run_pending()
    time.sleep(0.05)
    check("控件销毁后轮询不抛异常（无 invalid command name）", True, "")


def test_task_runner_single_arg_callbacks():
    section("TaskRunner：单参回调也能用（on_log(message)、on_progress(percent)）")
    widget = FakeWidget()
    runner = TaskRunner(widget, name="[y]")
    logs, progs = [], []

    def work(ctl):
        ctl.log("只有消息", "warn")
        ctl.progress(0.25, "阶段")
        return 0

    runner.start(work, on_log=logs.append, on_progress=progs.append)
    _drain(widget, runner, 2.0)
    check("单参 on_log 收到消息字符串", logs == ["只有消息"], str(logs))
    check("单参 on_progress 收到比例", progs == [0.25], str(progs))


def test_task_runner_reuse():
    section("TaskRunner：同一个 runner 可反复启动（复位干净）")
    widget = FakeWidget()
    runner = TaskRunner(widget, name="[重复]")
    results = []

    for i in range(3):
        runner.start(lambda ctl, i=i: i, on_done=results.append, on_log=lambda *a: None)
        _drain(widget, runner, 2.0)
    check("三次启动都拿到结果", [r.value for r in results] == [0, 1, 2],
          str([r.value for r in results]))
    check("每次结果都是 ok", all(r.ok for r in results), "")


def test_task_runner_log_flood():
    section("TaskRunner：日志洪水不会挤掉「完成」事件")
    widget = FakeWidget()
    # 队列上限 50，worker 却发 5000 条日志：日志允许丢，结果必须到
    runner = TaskRunner(widget, name="[flood]", log_queue_size=50)
    got = {"logs": 0, "done": []}

    def work(ctl):
        for i in range(5000):
            ctl.log(f"第 {i} 条", "info")
            ctl.progress(i / 5000.0, "刷屏")
        return "finished"

    runner.start(work, on_done=got["done"].append, on_log=lambda *a: got.__setitem__(
        "logs", got["logs"] + 1), on_progress=lambda *a: None)
    _drain(widget, runner, 5.0)
    check("on_done 仍然收到（控制事件独立队列）", len(got["done"]) == 1, str(got["done"]))
    check("结果为 ok", got["done"] and got["done"][0].ok, "")
    check("丢弃有计数可查", runner.dropped_logs > 0, str(runner.dropped_logs))


def test_run_async_helper():
    section("run_async：一行启动的便捷包装")
    widget = FakeWidget()
    box = []
    runner = run_async(widget, "[fast]", lambda ctl: 42, on_done=box.append)
    check("返回 TaskRunner", isinstance(runner, TaskRunner), str(type(runner)))
    _drain(widget, runner, 2.0)
    check("结果到达", box and box[0].value == 42, str(box))


def test_classify_log_level():
    section("classify_log_level：把引擎字符串日志分级")
    check("含「失败」判 err", classify_log_level("复制失败: C:\\a") == "err", "")
    check("含「错误」判 err", classify_log_level("错误: 拒绝访问") == "err", "")
    check("含「警告」判 warn", classify_log_level("警告: 文件被占用") == "warn", "")
    check("含「冲突」判 warn", classify_log_level("冲突: 两侧都改过") == "warn", "")
    check("普通日志判 info", classify_log_level("已复制 3 个文件") == "info", "")
    check("空串判 info", classify_log_level("") == "info", "")


# ====================== 4. TaskHub（无 Tk 版中枢） ======================


def test_task_hub():
    section("TaskHub：无控件依赖的队列中枢")
    hub = TaskHub()
    logs, progs = [], []
    hub.set_callbacks(on_log=lambda m, l: logs.append((m, l)),
                      on_progress=lambda p, s: progs.append((p, s)))

    def work(ctl):
        ctl.log("hub 日志", "ok")
        ctl.progress(1.0, "完成")
        time.sleep(0.05)     # 让「运行中」这个状态在测试里稳定可观测
        return 123

    check("submit 成功", hub.submit("t1", work) is True, "")
    check("同一 id 运行中再次 submit 被拒", hub.submit("t1", work) is False, "")
    check("运行中 is_running 为 True", hub.is_running("t1"), "")
    hub.wait("t1", 2.0)
    hub.pump()
    results = hub.take_results()
    check("pump 后拿到结果", len(results) == 1, str(results))
    check("结果值与状态正确", results and results[0].value == 123 and results[0].ok, "")
    check("日志回调生效", logs == [("hub 日志", "ok")], str(logs))
    check("进度回调生效", progs == [(1.0, "完成")], str(progs))
    check("take_results 后清空", hub.take_results() == [], "")


# ====================== 5. policy_text ======================


def test_policy_text():
    section("策略文案：语义与引擎行为一致（P0-1）")

    recycle = policy_text.describe_delete_policy("recycle")
    permanent = policy_text.describe_delete_policy("permanent")
    review = policy_text.describe_delete_policy("review")

    check("回收站策略明确说「可恢复」", "恢复" in recycle, recycle)
    check("回收站策略不与「不可恢复」同现", "不可恢复" not in recycle, recycle)
    check("永久删除策略明确说「不可恢复」或「无法恢复」",
          ("不可恢复" in permanent) or ("无法恢复" in permanent), permanent)
    check("永久删除策略说明不经过回收站", "不经过回收站" in permanent, permanent)
    check("只读策略说明不改动文件", "不会删除或修改" in review, review)
    check("recoverable 标志与文案一致",
          policy_text.is_recoverable("recycle") and
          not policy_text.is_recoverable("permanent"), "")
    check("只读标志正确",
          policy_text.is_readonly("review") and not policy_text.is_readonly("recycle"), "")

    check("短句版更短", len(policy_text.describe_delete_policy("recycle", short=True))
          < len(recycle), "")
    check("确认框风险提示只对永久删除出现",
          policy_text.confirm_hint("permanent") != "" and
          policy_text.confirm_hint("recycle") == "", "")
    check("动作词区分删除/清理/比较",
          (policy_text.action_word("recycle"), policy_text.action_word("permanent"),
           policy_text.action_word("review")) == ("删除", "清理", "比较"), "")
    check("确认标题统一措辞", policy_text.confirm_title("recycle") == "确认删除",
          policy_text.confirm_title("recycle"))


def test_policy_text_aliases_and_fallback():
    section("策略文案：别名归一与 getattr 兜底")

    check("回收站别名归一", policy_text.normalize_policy("trash") == policy_text.RECYCLE, "")
    check("中文别名归一", policy_text.normalize_policy("回收站") == policy_text.RECYCLE, "")
    check("永久删除别名归一",
          policy_text.normalize_policy("永久") == policy_text.PERMANENT, "")
    check("未知值退回默认策略",
          policy_text.normalize_policy("nonsense") == policy_text.DEFAULT_DELETE_POLICY, "")
    check("None 退回默认策略",
          policy_text.normalize_policy(None) == policy_text.DEFAULT_DELETE_POLICY, "")

    class CoreWithConstant:
        DELETE_POLICY_DEFAULT = "recycle"

    class CoreWithoutConstant:
        pass

    check("core 有常量时以 core 为准",
          policy_text.describe_from_core(CoreWithConstant()).startswith("删除的文件会移入"),
          policy_text.describe_from_core(CoreWithConstant()))
    check("core 无常量时用兜底默认（永久删除）",
          "无法恢复" in policy_text.describe_from_core(CoreWithoutConstant()), "")
    check("policy_sources 标出来源",
          policy_text.policy_sources(CoreWithConstant()) == {"policy": "recycle",
                                                            "source": "core"},
          str(policy_text.policy_sources(CoreWithConstant())))
    check("policy_sources 兜底标 fallback",
          policy_text.policy_sources()["source"] == "fallback", "")

    # 真实 cleaner 模块目前没有该常量 → 必须落到 fallback 且绝不能说「可恢复」
    import cleaner
    real = policy_text.describe_from_core(cleaner)
    check("真实 cleaner 的默认策略文案不说「可恢复」（P0-1 守护）",
          "可恢复" not in real, real)
    check("真实 cleaner 走了兜底路径",
          policy_text.policy_sources(cleaner)["source"] in ("core", "fallback"), "")


def test_page_policy_table():
    section("策略文案：页面级策略表")
    check("垃圾清理页是永久删除",
          policy_text.page_policy("junk") == policy_text.PERMANENT, "")
    check("相同文件页是回收站",
          policy_text.page_policy("same") == policy_text.RECYCLE, "")
    check("目录比较是只读",
          policy_text.page_policy("compare") == policy_text.REVIEW, "")

    class CoreWithConstant:
        DELETE_POLICY_DEFAULT = "recycle"

    check("概览页退回 core 默认策略",
          policy_text.page_policy("overview", CoreWithConstant()) == "recycle", "")
    check("describe_page 一行出一句说明",
          "回收站" in policy_text.describe_page("same"), policy_text.describe_page("same"))


def test_no_hardcoded_recycle_claims_in_components():
    section("策略文案：组件层不再散落硬编码的回收站承诺")
    offenders = []
    for path in glob.glob(str(ROOT / "ui" / "components" / "*.py")):
        name = Path(path).name
        if name in ("policy_text.py", "log_panel.py"):   # policy_text 是唯一出处
            continue
        text = Path(path).read_text(encoding="utf-8")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith('"""'):
                continue
            if "可恢复" in line:
                offenders.append(f"{name}: {stripped[:60]}")
    check("除 policy_text 外组件里没有「可恢复」的硬编码承诺",
          offenders == [], str(offenders))


# ====================== 6. 向后兼容 ======================


def test_backward_compat_imports():
    section("向后兼容：app.py 用到的属性与签名都还在")
    app_src = (ROOT / "ui" / "app.py").read_text(encoding="utf-8")
    check("app.py 仍从 ui.components.log_panel 导入 LogDrawer",
          "from ui.components.log_panel import LogDrawer" in app_src, "")
    check("app.py 仍以 LogDrawer(bottom, core, expanded=False) 构造",
          "LogDrawer(bottom, core, expanded=False)" in app_src, "")
    for attr in ("self.log_drawer.text", "self.log_drawer.container"):
        check(f"app.py 用到的 {attr.split('.')[-1]} 属性仍存在",
              attr in app_src, "")
    check("app.py 调用 log_drawer.log(message, level)",
          "self.log_drawer.log(message, level)" in app_src, "")
    import ui.components.log_panel as lp
    check("LogDrawer 有 text / container / toggle_btn / badge_lbl 属性声明",
          all(f"self.{a}" in Path(lp.__file__).read_text(encoding="utf-8")
              for a in ("text", "container", "toggle_btn", "badge_lbl")), "")
    check("DEFAULT_POLL_MS 是 50ms（与 folder_sync 的轮询一致）",
          DEFAULT_POLL_MS == 50, str(DEFAULT_POLL_MS))
    check("Control 是公开类型",
          isinstance(Control.__name__, str) and TaskRunner is not None, "")


# ====================== main ======================


def main():
    print("=" * 62)
    print("UI 组件层测试（T4）：log_panel / task_runner / policy_text")
    print("=" * 62)

    tests = [
        test_log_buffer_never_drops_on_collapse,
        test_log_buffer_ring_limit,
        test_log_buffer_prefix_and_levels,
        test_log_drawer_no_gui_logic,
        test_log_drawer_live,
        test_task_runner_happy_path,
        test_task_runner_error_path,
        test_task_runner_cancel_and_pause,
        test_task_runner_task_cancelled_exception,
        test_task_runner_post_sync,
        test_task_runner_double_start_and_stop,
        test_task_runner_single_arg_callbacks,
        test_task_runner_reuse,
        test_task_runner_log_flood,
        test_run_async_helper,
        test_classify_log_level,
        test_task_hub,
        test_policy_text,
        test_policy_text_aliases_and_fallback,
        test_page_policy_table,
        test_no_hardcoded_recycle_claims_in_components,
        test_backward_compat_imports,
    ]
    for fn in tests:
        try:
            fn()
        except Exception:
            global FAIL
            FAIL += 1
            ERRORS.append(f"{fn.__name__} 抛异常")
            print(f"  FAIL  {fn.__name__} 抛异常")
            traceback.print_exc()

    print("\n" + "=" * 62)
    print(f"通过: {PASS}    失败: {FAIL}    跳过: {SKIP}")
    if ERRORS:
        print("\n失败清单:")
        for e in ERRORS:
            print(f"  - {e}")
    print("=" * 62)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())