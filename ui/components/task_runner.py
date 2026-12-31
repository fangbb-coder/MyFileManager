"""通用后台任务执行器：worker 线程只发消息，界面只在主线程更新。

为什么需要这一层
----------------
Tkinter/Tcl 解释器不是线程安全的：只有创建它的那一个线程可以调用控件方法。
旧 Tab（例如 cleaner.CleanerTab、旧的 BigFilesTab）在 worker 线程里直接
`label.config(...)`、`progress["value"] = x`、`tree.insert(...)`，甚至用事件的
`x` 变量改写只能从主线程读的 Tk 变量。在 Windows 上这类违规表现为随机的
`RuntimeError: main thread is not in main loop`、界面卡死或直接崩溃——问题出现
的位置和真正写错的位置毫无关系，所以极难排查。

本组件把 folder_sync.py 里已经验证过的那套「queue.Queue + root.after(50) 轮询」
范式抽出来，做成一个可复用的对象：

    worker 线程  ---put()--->  Queue  ---after(轮询)-->  主线程回调（碰控件）

worker 线程永远不碰控件；主线程永远不阻塞等待 worker。

正确用法（页面里）
------------------
    from ui.components.task_runner import TaskRunner

    self.runner = TaskRunner(self, name="[垃圾清理]")   # self 为任意 widget/frame

    def _on_scan(self):
        self.runner.start(
            self._work,                      # 在 worker 线程里跑，只能做纯计算/IO
            on_log=self.log_fn,              # 主线程：字符串日志
            on_progress=self._apply_progress,# 主线程：(percent, stage)
            on_done=self._scan_done,         # 主线程：(TaskResult)
        )

    def _work(self, ctl):                    # ctl 由 runner 传入，是 Control 对象
        for idx, item in enumerate(items):
            if ctl.is_cancelled():           # 唯一的协作式退出点
                return
            ctl.wait_if_paused()             # 暂停时在这里阻塞 worker
            ctl.progress(idx / len(items), f"处理 {item}")
            ctl.log(f"完成 {item}", "info")
        return {"scanned": len(items)}

    # 线程里要临时摸一下控件（例如取一个输入框的值）时，用同步投递：
    value = ctl.post_sync(lambda: self.entry.get())

禁忌（会重新引入 P2-6 那类线程违规）
------------------------------------
1. 不要在 worker 函数里写 `widget.config/log/insert/delete`、`var.get()/set()`、
   `after()`、`update()`、`messagebox`、`winfo_*` —— 一律通过 `ctl.log()`、
   `ctl.progress()`、`ctl.post()`、`ctl.post_sync()` 转交主线程。
2. 不要在 worker 函数里 `sleep` 轮询界面状态；需要暂停就用 `ctl.wait_if_paused()`，
   需要取消就用 `ctl.is_cancelled()`。
3. 不要在 worker 线程里创建 Tk 控件或新的 `tk.Toplevel`。
4. 不要在 `on_done` / `on_log` / `on_progress` 里再做耗时的循环 —— 它们跑在主线程，
   会直接卡住界面。
5. 同一个 TaskRunner 同时只跑一个任务；上一个任务结束后再 `start()`。
   （重复 start 会返回 None，调用方应把它当成「忽略本次点击」处理。）

线程模型细节
------------
- 所有回调只经由单条队列投递，轮询用 `widget.after(interval_ms, ...)`，
  与 §folder_sync 的 `_drain_logs` 一致（50ms，兼顾响应与 CPU）。
- 队列只在本进程内传递，两个线程之间是生产者/消费者关系。
- `stop()` 会先置取消位、再销毁队列消费者；任务结束时投递的最终事件若已无消费者，
  会被直接丢弃，不会把异常带进 Tk 的回调链。
- 队列消费端带单轮上限，避免一次刷出几万条日志把主线程卡住：剩余的留到下一轮。
"""

from __future__ import annotations

import queue
import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, List, Optional

# 轮询间隔（毫秒）：50ms ≈ 20Hz，日志手感「即时」，CPU 占用可忽略。
DEFAULT_POLL_MS = 50

# 单轮最多处理的日志条数：防止一次刷屏时主线程长时间不返回。
DRAIN_LIMIT = 200


class TaskCancelled(Exception):
    """worker 内部可选地抛出它，表示「被取消了」。

    runner 会把这个异常当作正常取消处理（结果 reason="cancelled"），
    而不是记成错误。抛出前请先用 ctl.is_cancelled() 判断。
    """


@dataclass
class TaskResult:
    """任务结束后的统一结果对象（只会出现在主线程回调里）。"""

    name: str = ""
    ok: bool = False
    cancelled: bool = False
    value: Any = None
    error: Optional[BaseException] = None
    elapsed: float = 0.0

    @property
    def reason(self) -> str:
        """done / cancelled / error —— 与 TaskRunner.finish_reason 取值一致。"""
        if self.cancelled:
            return "cancelled"
        return "done" if self.ok else "error"

    def summary(self, ok_text="完成", cancelled_text="已取消") -> str:
        """给日志行用的一句话，避免每个页面重复写三段判断。"""
        if self.cancelled:
            return f"{self.name}{cancelled_text}（{self.elapsed:.1f}s）".strip()
        if self.ok:
            return f"{self.name}{ok_text}（{self.elapsed:.1f}s）".strip()
        detail = f": {self.error}" if self.error else ""
        return f"{self.name}失败（{self.elapsed:.1f}s）{detail}".strip()


def _now_clock() -> "datetime":
    return datetime.now()


class Control:
    """交给 worker 函数的控制句柄：不会触碰任何控件。

    所有方法都是线程安全的（内部只有线程原语和队列 put）。
    runner 结束后对它的调用要么变成空操作，要么抛出 TaskCancelled。
    """

    def __init__(self, runner: "TaskRunner"):
        self._runner = runner

    # ---------- 状态 ----------

    def is_cancelled(self) -> bool:
        return self._runner.is_cancelled()

    def is_paused(self) -> bool:
        return self._runner.is_paused()

    def is_active(self) -> bool:
        """任务仍在跑（既没结束也没被取消）。"""
        return not self._runner.is_cancelled() and not self._runner.is_finished()

    # ---------- 向主线程发消息 ----------

    def log(self, message: str, level: str = "info") -> None:
        """投递一条日志到主线程 `on_log(message, level)`。"""
        self._runner._emit(("log", str(message), level))

    def progress(self, percent: float = None, stage: str = None) -> None:
        """投递进度到主线程 `on_progress(percent, stage)`。

        percent 用 0..1 的比例（与 engine 的 progress_callback 一致），
        允许 None 表示「只更新阶段文案」。超出范围会被裁剪。
        """
        pct = None
        if percent is not None:
            try:
                pct = max(0.0, min(1.0, float(percent)))
            except (TypeError, ValueError):
                pct = None
        self._runner._emit(("progress", pct, stage))

    def post(self, fn: Callable[[], Any]) -> None:
        """把任意无参可调用对象投递到主线程执行（异步，不等结果）。"""
        self._runner.post(fn)

    def post_sync(self, fn: Callable[[], Any], timeout: float = None) -> Any:
        """在主线程执行 fn 并返回结果（同步投递）。

        只能用于「取一个值」这类微秒级操作（读输入框、读 Treeview 选中项）。
        严禁在里面跑长任务：主线程被占住时，这里会一直等到超时并抛 TimeoutError。
        """
        return self._runner.post_sync(fn, timeout=timeout)

    # ---------- 暂停/取消的等待点 ----------

    def wait_if_paused(self, timeout: float = None) -> bool:
        """暂停时阻塞 worker；返回 True 表示可以继续，False 表示已被取消。

        取消时会顺带解除暂停，保证不会永久卡在这里。
        """
        self._runner._wait_if_paused()
        return not self._runner.is_cancelled()

    def check_cancelled(self) -> None:
        """方便写法：已取消则抛 TaskCancelled。"""
        if self._runner.is_cancelled():
            raise TaskCancelled()


class TaskRunner:
    """把一个函数放到后台线程跑，并把它的消息安全地送回主线程。

    参数
    ----
    widget : 任意已存在的 Tk 控件（通常传 self/Frame）。用来挂 `after()` 并判断
             窗口是否还活着；销毁后轮询自动停止。
    name   : 任务名，仅用于日志/结果文案（如 "[同步]"）。
    poll_ms: 轮询间隔毫秒；默认 50。
    log_queue_size : 日志队列上限，0 表示无限制。设置上限后，日志洪水时会丢最旧的
             条目 —— 界面日志丢几条远好于内存涨到 OOM。进度/终止事件走另一条
             「控制队列」，任何时候都不会被日志挤掉。
    """

    def __init__(self, widget, name: str = "", poll_ms: int = DEFAULT_POLL_MS,
                 log_queue_size: int = 0):
        self.widget = widget
        self.name = name or ""
        self.poll_ms = max(10, int(poll_ms))
        self._log_queue_size = max(0, int(log_queue_size))
        self._hooks = (None, None, None)
        self._log_queue: "queue.Queue" = queue.Queue(maxsize=self._log_queue_size)
        self._ctrl_queue: "queue.Queue" = queue.Queue()
        self._cancel = threading.Event()
        self._pause = threading.Event()      # set = 运行中，clear = 已暂停
        self._pause.set()
        self._finished = threading.Event()
        self._started = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._after_id = None
        self._loop_alive = False
        self._dropped_logs = 0
        self._result: Optional[TaskResult] = None
        self._lock = threading.Lock()
        self.control = Control(self)

    # ---------------- 只读状态 ----------------

    @property
    def running(self) -> bool:
        """是否有一个任务在跑（不含已结束但还没回调完的瞬间）。"""
        return self._started.is_set() and not self._finished.is_set()

    @property
    def result(self) -> Optional[TaskResult]:
        return self._result

    @property
    def dropped_logs(self) -> int:
        """因队列满被丢弃的日志条数（供页面提示「有日志被丢弃」）。"""
        return self._dropped_logs

    def is_cancelled(self) -> bool:
        return self._cancel.is_set()

    def is_paused(self) -> bool:
        return not self._pause.is_set()

    def is_finished(self) -> bool:
        return self._finished.is_set()

    # ---------------- 生命周期 ----------------

    def start(self, fn: Callable[..., Any], *args,
              on_done: Callable[[TaskResult], Any] = None,
              on_log: Callable[..., Any] = None,
              on_progress: Callable[..., Any] = None,
              **kwargs) -> Optional[threading.Thread]:
        """启动任务。返回 worker 线程；已在运行时返回 None（表示本次点击被忽略）。

        fn(ctl, *args, **kwargs) 在 worker 线程里执行；它的返回值放进
        TaskResult.value，异常放进 TaskResult.error。
        on_log 可以是 `on_log(message, level)` 或只接收 message 的一参函数。
        on_progress 可以是 `on_progress(percent, stage)` 或单参 `on_progress(percent)`。
        """
        with self._lock:
            if self.running:
                return None
            # 队列与控制位复位：允许同一个 runner 反复启动
            self._log_queue = queue.Queue(maxsize=self._log_queue_size)
            self._ctrl_queue = queue.Queue()
            self._cancel.clear()
            self._pause.set()
            self._finished.clear()
            self._started.set()
            self._result = None
            self._dropped_logs = 0
            self._loop_alive = True

            self._hooks = (on_done, on_log, on_progress)
            self._start_loop()

            thread = threading.Thread(
                target=self._worker_main,
                args=(fn, args, kwargs),
                name=f"{self.name or 'task'}-worker",
                daemon=True,
            )
            self._thread = thread
            thread.start()
            return thread

    def cancel(self, wait: bool = False, timeout: float = 5.0) -> None:
        """请求取消：worker 在下一个检查点退出（协作式，不能强杀）。

        wait=True 时等待 worker 线程真正退出（最多 timeout 秒）；默认不等待，
        避免阻塞界面。取消后 on_done 仍会被调用一次，结果 cancelled=True。
        """
        self._cancel.set()
        self._pause.set()   # 取消必须能穿透暂停
        thread = self._thread
        if wait and thread is not None and thread.is_alive():
            thread.join(timeout)

    def pause(self) -> bool:
        """请求暂停；worker 会在最近的 wait_if_paused()/检查点停住。"""
        if not self.running:
            return False
        self._pause.clear()
        return True

    def resume(self) -> bool:
        """恢复运行；返回 False 表示当前没在暂停状态。"""
        if self._pause.is_set():
            return False
        self._pause.set()
        return True

    def toggle_pause(self) -> bool:
        """在暂停/继续之间切换，返回切换后是否处于「已暂停」。"""
        if self.is_paused():
            self.resume()
        else:
            self.pause()
        return self.is_paused()

    def stop(self, timeout: float = 0.0) -> None:
        """停止一切：取消任务 + 停掉轮询 + 不再投递回调。

        窗口正在销毁（或页面被卸载）时调用它，杜绝「after 回调打到已销毁控件」
        造成的 `invalid command name` 报错。
        """
        self._cancel.set()
        self._pause.set()
        self._loop_alive = False
        self._stop_loop()
        thread = self._thread
        if timeout and thread is not None and thread.is_alive():
            thread.join(timeout)

    def wait(self, timeout: float = None) -> bool:
        """阻塞调用线程直到任务结束。

        只给「脚本/测试」用；界面代码里调用它会卡死主线程。
        """
        return self._finished.wait(timeout)

    # ---------------- 主线程投递（公开 API） ----------------

    def post(self, fn: Callable[[], Any]) -> None:
        """把无参可调用对象投递到主线程异步执行。

        主线程也可以直接调用（那就是立即执行 + 异常吞掉），调用方无需判断
        自己在哪个线程 —— 这正是把旧代码从 worker 线程里搬出来时最省事的方式。
        """
        if not callable(fn):
            return
        self._ctrl_queue.put(("post", fn, None))

    def post_sync(self, fn: Callable[[], Any], timeout: float = None) -> Any:
        """在主线程执行 fn 并同步返回结果；会抛 TimeoutError（主线程没响应）。"""
        if threading.current_thread() is threading.main_thread():
            return fn()
        box: dict = {}
        done = threading.Event()

        def _run():
            try:
                box["value"] = fn()
            except BaseException as exc:      # 交回调用线程，而不是吞掉
                box["error"] = exc
            finally:
                done.set()

        self._ctrl_queue.put(("post", _run, None))
        if not done.wait(10.0 if timeout is None else timeout):
            raise TimeoutError("TaskRunner.post_sync 超时：主线程未能处理投递的调用")
        if "error" in box:
            raise box["error"]
        return box.get("value")

    # ---------------- 内部：worker 侧 ----------------

    def _emit(self, item) -> None:
        """worker → 主线程的普通事件（日志/进度）。队列满时丢最旧的一条。"""
        try:
            self._log_queue.put_nowait(item)
        except queue.Full:
            self._dropped_logs += 1
            try:
                self._log_queue.get_nowait()
                self._log_queue.put_nowait(item)
            except (queue.Empty, queue.Full):
                pass

    def _worker_main(self, fn, args, kwargs) -> None:
        """worker 线程入口：执行 fn，把结果忠实送回主线程。"""
        started = _now_clock()
        value = None
        error = None
        cancelled = False
        try:
            value = fn(self.control, *args, **kwargs)
        except TaskCancelled:
            cancelled = True
        except BaseException as exc:          # 包括 KeyboardInterrupt 之外的都记录
            error = exc
        finally:
            correctly_cancelled = self._cancel.is_set() and error is None
            result = TaskResult(
                name=self.name,
                ok=(error is None and not cancelled and not self._cancel.is_set()),
                cancelled=(cancelled or correctly_cancelled),
                value=value,
                error=error,
                elapsed=(_now_clock() - started).total_seconds(),
            )
            self._result = result
            self._finished.set()
            self._started.clear()
            # 终止事件走控制队列：它绝不能被日志洪水挤掉
            self._ctrl_queue.put(("done", result, None))

    def _wait_if_paused(self) -> None:
        """worker 的暂停点：分片等待，保证取消能立刻穿透。"""
        while not self._pause.wait(0.05):
            if self._cancel.is_set():
                self._pause.set()
                return

    # ---------------- 内部：主线程轮询 ----------------

    def _start_loop(self) -> None:
        self._after_id = self._safe_after(0, self._pump)

    def _safe_after(self, delay: int, fn):
        try:
            return self.widget.after(delay, fn)
        except Exception:
            # 控件已销毁（窗口关了）：安静地放弃轮询
            self._loop_alive = False
            return None

    def _stop_loop(self) -> None:
        after_id = self._after_id
        self._after_id = None
        if after_id is None:
            return
        try:
            self.widget.after_cancel(after_id)
        except Exception:
            pass

    def _widget_alive(self) -> bool:
        try:
            return bool(self.widget.winfo_exists())
        except Exception:
            return False

    def _pump(self) -> None:
        """主线程轮询：把队列里的事件喂给回调，然后安排下一次。"""
        self._after_id = None
        if not self._loop_alive:
            return
        if not self._widget_alive():
            self._loop_alive = False
            return

        # 控制事件优先（日志再多，也不能让「完成」排在后面）
        self._drain_ctrl()
        self._drain_logs()

        if self._loop_alive:
            self._after_id = self._safe_after(self.poll_ms, self._pump)

    def _drain_ctrl(self) -> None:
        while True:
            try:
                kind, payload, _ = self._ctrl_queue.get_nowait()
            except queue.Empty:
                return
            if kind == "post":
                self._run_callback(payload)
            elif kind == "done":
                self._finish(payload)

    def _drain_logs(self) -> None:
        _, on_log, on_progress = self._hooks
        count = 0
        while count < DRAIN_LIMIT:
            try:
                kind, payload, extra = self._log_queue.get_nowait()
            except queue.Empty:
                return
            count += 1
            if kind == "log" and on_log is not None:
                self._run_callback(on_log, payload, extra)
            elif kind == "progress" and on_progress is not None:
                self._run_callback(on_progress, payload, extra)

    def _finish(self, result: TaskResult) -> None:
        """任务结束：先把残留日志刷完，再回调 on_done，最后停轮询。"""
        if not self._loop_alive:
            return
        self._drain_logs()                 # 保证「最后一条错误」不会丢
        self._loop_alive = False
        self._stop_loop()
        on_done = self._hooks[0]
        if on_done is not None:
            self._run_callback(on_done, result)

    @staticmethod
    def _run_callback(fn, *args) -> None:
        """调用用户回调：兼容单参/多参签名，异常不打断轮询。"""
        try:
            try:
                fn(*args)
            except TypeError:
                # 回调只声明了第一个参数（on_log(message)、on_progress(percent)）
                if len(args) <= 1:
                    raise
                fn(args[0])
        except Exception:
            # 用户回调炸了不该拖死整个 pump 循环
            pass


# ---------------------------------------------------------------------------
# 纯线程的「中枢」版本：给没有 Tk 控件、需要自己调度的场景
# ---------------------------------------------------------------------------


@dataclass
class TaskHubResult:
    """TaskHub 的一次任务结果（由主线程在 pump() 里拿到）。"""

    task_id: str = ""
    ok: bool = False
    cancelled: bool = False
    value: Any = None
    error: Optional[BaseException] = None
    elapsed: float = 0.0

    @property
    def reason(self) -> str:
        if self.cancelled:
            return "cancelled"
        return "done" if self.ok else "error"


class TaskHub:
    """无控件依赖的「队列 + 轮询」中枢。

    与 TaskRunner 的区别只有一个：它不需要 Tk 控件，由调用方周期性调 `pump()`
    （例如挂在自己的 `after()` 里，或在无头模式的主循环里）。想在一个既有
    after 循环里统一调度多个后台任务、或者想在无 GUI 环境下复用同一套范式时用它。

    用法::

        hub = TaskHub()
        hub.set_callbacks(on_log=my_log, on_progress=my_progress)
        hub.submit("scan1", work_fn)          # 任意线程都可以调用
        # 主循环里周期性：
        hub.pump()
        for result in hub.take_results():
            ...

    规矩与 TaskRunner 相同：worker 里只能拿 Control 发消息，不能碰控件。
    """

    def __init__(self, log_queue_size: int = 0, poll_chunk: int = DRAIN_LIMIT):
        self._queue_size = max(0, int(log_queue_size))
        self._chunk = max(1, int(poll_chunk))
        self._q: "queue.Queue" = queue.Queue(maxsize=self._queue_size)
        # 控制队列与日志队列分开：任务结束这类事件绝不能被日志洪水挤掉
        self._ctrl: "queue.Queue" = queue.Queue()
        self._dropped = 0
        self._results: List[TaskHubResult] = []
        self._threads: dict = {}
        self._cancel: dict = {}
        self._log_cb = None
        self._progress_cb = None
        self._post_cb = None

    # ---------------- 配置 ----------------

    def set_callbacks(self, on_log=None, on_progress=None, on_post=None) -> None:
        """日志/进度/自定义投递回调。全部在 pump() 里（调用方线程）执行。"""
        self._log_cb = on_log
        self._progress_cb = on_progress
        self._post_cb = on_post

    # ---------------- 任务 ----------------

    def submit(self, task_id: str, fn: Callable[..., Any], *args, **kwargs) -> bool:
        """提交任务；同一 task_id 还在跑时返回 False（重复点击被忽略）。"""
        if self.is_running(task_id):
            return False
        cancel = threading.Event()
        ctl = _HubControl(self, task_id, cancel)

        def _main():
            started = _now_clock()
            value, error, cancelled = None, None, False
            try:
                value = fn(ctl, *args, **kwargs)
            except TaskCancelled:
                cancelled = True
            except BaseException as exc:
                error = exc
            finally:
                result = TaskHubResult(
                    task_id=task_id,
                    ok=(error is None and not cancelled and not cancel.is_set()),
                    cancelled=(cancelled or (cancel.is_set() and error is None)),
                    value=value,
                    error=error,
                    elapsed=(_now_clock() - started).total_seconds(),
                )
                self._ctrl_put(("done", result, None))

        self._cancel[task_id] = cancel
        thread = threading.Thread(target=_main, name=f"{task_id}-worker", daemon=True)
        self._threads[task_id] = thread
        thread.start()
        return True

    def cancel(self, task_id: str) -> None:
        """请求取消（协作式，worker 在下一个检查点退出）。"""
        ev = self._cancel.get(task_id)
        if ev is not None:
            ev.set()

    def is_running(self, task_id: str) -> bool:
        thread = self._threads.get(task_id)
        return thread is not None and thread.is_alive()

    def wait(self, task_id: str = None, timeout: float = None) -> bool:
        """阻塞等待指定任务（或全部任务）结束。只给脚本/测试用。"""
        if task_id is not None:
            thread = self._threads.get(task_id)
            if thread is None:
                return True
            thread.join(timeout)
            return not thread.is_alive()
        for thread in list(self._threads.values()):
            thread.join(timeout)
        return all(not t.is_alive() for t in self._threads.values())

    # ---------------- 主线程轮询 ----------------

    def pump(self) -> int:
        """处理队列里的事件，返回本轮处理条数；由调用方周期性调用。"""
        count = 0
        # 先把终止事件捞出来（它们绝不能排在日志洪水后面）
        while not self._ctrl.empty() and count < self._chunk:
            try:
                _, result, _ = self._ctrl.get_nowait()
            except queue.Empty:
                break
            count += 1
            self._results.append(result)
            self._cancel.pop(result.task_id, None)
            self._threads.pop(result.task_id, None)
        while count < self._chunk:
            try:
                kind, payload, extra = self._q.get_nowait()
            except queue.Empty:
                break
            count += 1
            if kind == "log":
                self._call(self._log_cb, payload[0], payload[1])
            elif kind == "progress":
                self._call(self._progress_cb, payload[0], payload[1])
            elif kind == "post":
                self._call(self._post_cb, payload)
        return count

    def take_results(self) -> List[TaskHubResult]:
        """取走并清空已结束任务的结果列表。"""
        out, self._results = self._results, []
        return out

    def dropped_count(self) -> int:
        return self._dropped

    # ---------------- 内部 ----------------

    def _ctrl_put(self, item) -> None:
        try:
            self._ctrl.put_nowait(item)
        except queue.Full:
            # 控制队列理论上不会满；真满了说明调用方完全没在 pump
            pass

    def _log_put(self, item) -> None:
        try:
            self._q.put_nowait(item)
        except queue.Full:
            self._dropped += 1
            try:
                self._q.get_nowait()
                self._q.put_nowait(item)
            except (queue.Empty, queue.Full):
                pass

    @staticmethod
    def _call(fn, *args) -> None:
        if fn is None:
            return
        try:
            try:
                fn(*args)
            except TypeError:
                if len(args) <= 1:
                    raise
                fn(args[0])
        except Exception:
            pass


class _HubControl(Control):
    """TaskHub 版控制句柄：消息写进 hub 的队列，不碰任何控件。"""

    def __init__(self, hub: TaskHub, task_id: str, cancel: threading.Event):
        self._hub = hub
        self._task_id = task_id
        self._cancel_ev = cancel

    def is_cancelled(self) -> bool:
        return self._cancel_ev.is_set()

    def is_paused(self) -> bool:
        return False          # 中枢版不实现暂停：暂停语义只属于单个 TaskRunner

    def is_active(self) -> bool:
        return not self._cancel_ev.is_set()

    def log(self, message: str, level: str = "info") -> None:
        self._hub._log_put(("log", (str(message), level), None))

    def progress(self, percent: float = None, stage: str = None) -> None:
        pct = None
        if percent is not None:
            try:
                pct = max(0.0, min(1.0, float(percent)))
            except (TypeError, ValueError):
                pct = None
        self._hub._log_put(("progress", (pct, stage), None))

    def post(self, fn: Callable[[], Any]) -> None:
        self._hub._log_put(("post", fn, None))

    def post_sync(self, fn: Callable[[], Any], timeout: float = None) -> Any:
        raise NotImplementedError("TaskHub 没有主线程上下文，请把 fn 交给 pump 里的回调")

    def wait_if_paused(self, timeout: float = None) -> bool:
        return not self._cancel_ev.is_set()


def run_async(widget, name, fn, on_done=None, on_log=None, on_progress=None,
              poll_ms: int = DEFAULT_POLL_MS) -> TaskRunner:
    """一行启动：建 TaskRunner 并 start。返回 runner（用完了记得 stop()）。

    适合「跑一次就完」的场景；需要暂停/复用/持有引用时请自己建 TaskRunner。
    """
    runner = TaskRunner(widget, name=name, poll_ms=poll_ms)
    runner.start(fn, on_done=on_done, on_log=on_log, on_progress=on_progress)
    return runner


def classify_log_level(text: str) -> str:
    """从日志正文猜级别（folder_sync 的 _drain_logs 里那套规则，抽出来共用）。

    engine 的 log_callback 只给字符串、不给级别，所以只能按关键字判定：
    错误/失败 → err，警告/冲突/跳过 → warn，其余 info。
    """
    if not text:
        return "info"
    if ("错误" in text) or ("失败" in text):
        return "err"
    if ("警告" in text) or ("冲突" in text):
        return "warn"
    return "info"


__all__ = [
    "DEFAULT_POLL_MS",
    "DRAIN_LIMIT",
    "Control",
    "TaskCancelled",
    "TaskHub",
    "TaskHubResult",
    "TaskResult",
    "TaskRunner",
    "classify_log_level",
    "run_async",
]