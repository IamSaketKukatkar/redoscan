"""Run measurements in a child process that can always be stopped.

Python cannot interrupt ``re`` in the middle of a match: the engine is one C
call. A thread with a timeout would simply keep burning CPU. The only
robust way to put a deadline on a regex is to run it in another *process* and
kill that process.

``Sandbox`` owns one long-lived child (started with the ``spawn`` method, so
it behaves the same on Linux, macOS and Windows). Jobs are sent over a pipe.
Every wait has a timeout. If the child is too slow it is killed with
``Process.kill()`` (SIGKILL on POSIX, TerminateProcess on Windows) and a new
one is started for the next job. The tool therefore cannot hang, whatever the
pattern is.
"""

from __future__ import annotations

import contextlib
import multiprocessing
import time
from dataclasses import dataclass, field

from redoscan import _worker


@dataclass(slots=True)
class Measurement:
    """What came back from one job."""

    points: list[tuple[int, int, float, bool]] = field(
        default_factory=list
    )  # (pumps, length, seconds, matched)
    timed_out: tuple[int, int] | None = None  # (pumps, length) of the input that was running when killed
    timeout_seconds: float = 0.0
    error: str | None = None


class Sandbox:
    """One child process for timing regex matches, restarted after every kill."""

    def __init__(self, step_timeout: float = 3.0, job_timeout: float = 20.0, start_timeout: float = 60.0):
        self.step_timeout = step_timeout
        self.job_timeout = job_timeout
        self.start_timeout = start_timeout
        self._ctx = multiprocessing.get_context("spawn")
        self._proc = None
        self._conn = None
        self._fresh = True
        self.kills = 0

    def _ensure(self) -> None:
        if self._proc is not None and self._proc.is_alive():
            return
        self.close()
        parent, child = self._ctx.Pipe()
        proc = self._ctx.Process(target=_worker.worker_main, args=(child,), daemon=True)
        proc.start()
        child.close()
        self._proc, self._conn = proc, parent
        self._fresh = True

    def _kill(self) -> None:
        proc, conn = self._proc, self._conn
        self._proc = self._conn = None
        if conn is not None:
            with contextlib.suppress(OSError):
                conn.close()
        if proc is not None:
            try:
                if proc.is_alive():
                    proc.kill()
                proc.join(5)
            except (OSError, ValueError, AttributeError):
                pass

    def close(self) -> None:
        """Stop the child. Safe to call many times."""
        if self._conn is not None and self._proc is not None and self._proc.is_alive():
            try:
                self._conn.send(None)
                self._proc.join(0.5)
            except (OSError, ValueError):
                pass
        self._kill()

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def run(self, job: dict) -> Measurement:
        """Send one job and collect its measurements, never waiting longer than the timeouts."""
        result = Measurement()
        try:
            self._ensure()
            self._conn.send(job)
        except (OSError, ValueError) as exc:
            self._kill()
            result.error = f"could not start the measurement process: {exc}"
            return result
        deadline = time.monotonic() + self.job_timeout
        running: tuple[int, int] | None = None
        step_started = time.monotonic()
        # The first answer from a new child also pays for starting the interpreter.
        wait = self.step_timeout + (self.start_timeout if self._fresh else 0.0)
        while True:
            wait = min(wait, max(0.0, deadline - time.monotonic()) + 0.01)
            try:
                ready = self._conn.poll(wait)
                message = self._conn.recv() if ready else None
            except (EOFError, OSError):
                self._kill()
                result.error = "the measurement process stopped unexpectedly"
                return result
            if message is None:
                self._kill()
                self.kills += 1
                if running is None:
                    result.error = "the measurement process did not answer in time"
                else:
                    result.timed_out = running
                    result.timeout_seconds = time.monotonic() - step_started
                return result
            self._fresh = False
            wait = self.step_timeout
            kind = message[0]
            if kind == "start":
                running = (message[1], message[2])
                step_started = time.monotonic()
            elif kind == "point":
                result.points.append(tuple(message[1:5]))
                running = None
            elif kind == "error":
                result.error = message[1]
                return result
            elif kind == "done":
                return result
