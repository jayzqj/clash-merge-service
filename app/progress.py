"""Thread-safe live progress. Estimates are advisory, never schedule deadlines."""
import asyncio
import secrets
import threading
import time
from contextlib import contextmanager


class CheckTimings:
    """Measure wall time with at least one worker active for each check."""

    def __init__(self):
        self._lock = threading.Lock()
        self._active: dict[str, int] = {}
        self._started: dict[str, float] = {}
        self._seconds: dict[str, float] = {}

    @contextmanager
    def measure(self, name: str):
        with self._lock:
            if not self._active.get(name):
                self._started[name] = time.monotonic()
            self._active[name] = self._active.get(name, 0) + 1
        try:
            yield
        finally:
            with self._lock:
                self._active[name] -= 1
                if not self._active[name]:
                    elapsed = time.monotonic() - self._started.pop(name)
                    self._seconds[name] = self._seconds.get(name, 0.0) + elapsed

    def snapshot(self) -> dict[str, float]:
        with self._lock:
            return {name: round(seconds, 3) for name, seconds in self._seconds.items()}


class RunProgress:
    def __init__(self, previous=None, rounds=3, workers=1):
        self.lock = threading.Lock()
        self.started = time.monotonic()
        self.phase = "拉取订阅与规则"
        self.done = 0
        self.total = 0
        self.previous = previous or {}
        self.rounds = rounds
        self.workers = workers
        self.check_started = None
        self.run_id = secrets.token_hex(12)
        self.finish_requested = threading.Event()
        self.cancel_requested = threading.Event()
        self.interrupt = None
        self.checking = False
        self.total_nodes = 0
        self.completed_nodes = 0
        self.samples = 0

    def _can_finish(self):
        return (self.checking and 0 < self.completed_nodes < self.total_nodes
                and not self.finish_requested.is_set() and not self.cancel_requested.is_set())

    def request_cancel(self, run_id):
        with self.lock:
            if run_id != self.run_id or not self.interrupt or self.cancel_requested.is_set():
                return False
            self.cancel_requested.set()
            interrupt = self.interrupt
        interrupt()
        return True

    async def run_step(self, work, interrupt=None):
        task = asyncio.ensure_future(work)
        with self.lock:
            self.interrupt = interrupt or task.cancel
        try:
            result = await task
        except (asyncio.CancelledError, Exception):
            if not self.cancel_requested.is_set():
                raise
            raise RunCancelled() from None
        finally:
            with self.lock:
                self.interrupt = None
        if self.cancel_requested.is_set():
            raise RunCancelled()
        return result

    def request_finish(self, run_id):
        with self.lock:
            if run_id != self.run_id or not self._can_finish():
                return False
            self.finish_requested.set()
            return True

    def end_checks(self):
        with self.lock:
            self.checking = False

    def update(self, *, phase=None, units=0, total=None, add_total=0, nodes=0, total_nodes=None, samples=0):
        with self.lock:
            if total_nodes is not None:
                self.total_nodes = total_nodes
                self.checking = True
            self.completed_nodes += nodes
            self.samples += samples
            if phase: self.phase = phase
            if total is not None:
                self.total = total
                self.check_started = time.monotonic()
            self.total += add_total
            self.done += units

    def snapshot(self):
        with self.lock:
            elapsed = max(0, time.monotonic() - self.started)
            estimated = None
            basis = "等待检测样本"
            if self.total_nodes and self.completed_nodes >= min(50, self.total_nodes) and self.check_started is not None:
                check_elapsed = time.monotonic() - self.check_started
                remaining = self.total_nodes - self.completed_nodes
                estimated = elapsed + check_elapsed * remaining / self.completed_nodes + 10
                basis = "按已完成节点的平均耗时估算，链路重试会影响用时"
            elif not self.total_nodes and self.done and self.total and self.check_started is not None:
                check_elapsed = time.monotonic() - self.check_started
                estimated = elapsed + check_elapsed / self.done * max(0, self.total - self.done) + 10
                basis = "按当前采样进度估算；链路重试会调整"
            elif (self.previous.get("ok") and not self.previous.get("early_finish")
                  and self.previous.get("kind") != "reapply" and self.previous.get("duration_seconds")
                  and self.previous.get("connectivity_enabled", True) == bool(self.rounds)):
                estimated = self.previous["duration_seconds"] * (self.rounds + 1) / (self.previous.get("connectivity_rounds", 2) + 1)
                estimated *= self.previous.get("purity_workers", 1) / self.workers
                basis = "参考上一轮耗时与并发数"
            cancelled = self.cancel_requested.is_set()
            finishing = self.finish_requested.is_set() and not cancelled
            if finishing or cancelled:
                estimated = None
            phase = "正在等待当前节点完成" if finishing and self.checking else self.phase
            return {"elapsed_seconds": round(elapsed, 1), "run_id": self.run_id,
                    "can_cancel": self.interrupt is not None and not cancelled, "cancel_requested": cancelled,
                    "total_nodes": self.total_nodes, "completed_nodes": self.completed_nodes,
                    "connectivity_samples": self.samples if self.rounds else None,
                    "remaining_nodes": self.total_nodes - self.completed_nodes,
                    "can_finish": self._can_finish(), "finish_requested": finishing,
                    "estimated_total_seconds": round(max(elapsed, estimated), 1) if estimated is not None else None,
                    "estimate_basis": basis, "phase": "正在终止本次任务" if cancelled else phase,
                    "completed_units": self.done, "total_units": self.total}


class RunCancelled(Exception):
    pass
