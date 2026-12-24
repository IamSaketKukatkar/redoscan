"""The child process that runs the real ``re`` engine on attack strings.

It is a separate, tiny module on purpose: with the ``spawn`` start method the
child imports it from scratch, and it must not import anything heavy. It
never returns a traceback to the parent, only small tuples.

Protocol (over a ``multiprocessing`` pipe): the parent sends one job dict, the
child answers with ``("start", n, length)`` before each measurement,
``("point", n, length, seconds, matched)`` after it, and finally ``("done",)``
or ``("error", message)``. Because "start" is sent first, the parent knows
which input was running if it has to kill the child.
"""

from __future__ import annotations

import re
import sys
import time
import warnings


def measure(job: dict, send) -> None:
    """Run one job; ``send`` is called with each protocol message."""
    pattern = job["pattern"]
    prefix, pump, suffix = job["prefix"], job["pump"], job["suffix"]
    if job["is_bytes"]:
        pattern = pattern.encode("latin-1")
        prefix, pump, suffix = (s.encode("latin-1") for s in (prefix, pump, suffix))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compiled = re.compile(pattern, job["flags"])
    except (re.error, ValueError, TypeError, OverflowError, RecursionError, MemoryError) as exc:
        send(("error", f"re.compile failed: {exc}"[:300]))
        return
    run = getattr(compiled, job["mode"])
    stop_after = job["stop_after"]
    # On Windows the process CPU clock only ticks about every 16 ms, whatever it reports.
    fine_cpu_clock = sys.platform != "win32" and time.get_clock_info("process_time").resolution <= 1e-4
    for n in job["counts"]:
        text = prefix + pump * n + suffix
        send(("start", n, len(text)))
        best = None
        matched = False
        for _ in range(3):
            c0 = time.process_time()
            t0 = time.perf_counter()
            try:
                matched = run(text) is not None
            except (RecursionError, MemoryError) as exc:
                send(("error", f"{type(exc).__name__} while matching"))
                return
            wall = time.perf_counter() - t0
            cpu = time.process_time() - c0
            # CPU time ignores the moments when another process had the core, which
            # makes it the steadier number on a busy machine. Where the CPU clock is
            # coarse (Windows) the wall clock is used instead.
            took = cpu if fine_cpu_clock and 0 < cpu < wall else wall
            best = took if best is None or took < best else best
            if wall > 0.05:  # long enough that repeating it would only waste time
                break
        send(("point", n, len(text), best, matched))
        if best > stop_after:
            break
    send(("done",))


def worker_main(conn) -> None:
    """Entry point of the child process: serve jobs until the pipe closes."""
    try:
        while True:
            try:
                job = conn.recv()
            except (EOFError, OSError):
                return
            if job is None:
                return
            measure(job, conn.send)
    except (KeyboardInterrupt, BrokenPipeError, OSError):
        return
