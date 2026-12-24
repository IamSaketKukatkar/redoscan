"""The child process must answer, must be killable, and must come back after a kill."""

import time

from redoscan.sandbox import Sandbox


def job(pattern, counts, pump="a", suffix="!", mode="match", flags=0, is_bytes=False):
    return {
        "pattern": pattern,
        "is_bytes": is_bytes,
        "flags": flags,
        "mode": mode,
        "prefix": "",
        "pump": pump,
        "suffix": suffix,
        "counts": counts,
        "stop_after": 10.0,
    }


def test_measures_a_fast_regex(sandbox):
    m = sandbox.run(job(r"a+$", [1, 10, 100]))
    assert m.error is None and m.timed_out is None
    assert [(n, length) for n, length, _, _ in m.points] == [(1, 2), (10, 11), (100, 101)]
    assert all(t >= 0 for _, _, t, _ in m.points)
    assert all(matched is False for *_, matched in m.points)


def test_reports_whether_it_matched(sandbox):
    m = sandbox.run(job(r"a+", [3], suffix=""))
    assert m.points[0][3] is True


def test_invalid_pattern_is_an_error_not_a_crash(sandbox):
    m = sandbox.run(job(r"(", [1]))
    assert m.error and "re.compile failed" in m.error
    assert sandbox.run(job(r"a", [1])).error is None  # the same child is still usable


def test_bytes_pattern_runs_on_bytes(sandbox):
    m = sandbox.run(job("\\xff+$", [5], pump="\xff", suffix="", is_bytes=True))
    assert m.error is None and m.points[0][3] is True


def test_catastrophic_regex_is_killed_and_the_sandbox_recovers():
    with Sandbox(step_timeout=1.0, job_timeout=8.0) as box:
        started = time.monotonic()
        m = box.run(job(r"(a+)+$", [5, 60]))
        elapsed = time.monotonic() - started
        assert m.timed_out == (60, 61)
        assert m.timeout_seconds >= 0.9
        assert len(m.points) == 1  # the 5-character input finished
        assert elapsed < 60  # generous: includes starting the interpreter on a slow machine
        assert box.kills == 1
        again = box.run(job(r"a+$", [3]))
        assert again.error is None and len(again.points) == 1


def test_close_is_idempotent_and_run_restarts_the_child():
    box = Sandbox(step_timeout=2.0)
    assert box.run(job(r"a", [1])).error is None
    box.close()
    box.close()
    assert box.run(job(r"a", [1])).error is None
    box.close()


def test_worker_handles_recursion_and_memory_errors_as_messages():
    from redoscan import _worker

    sent = []
    _worker.measure(job(r"(" * 3000 + ")" * 3000, [1]), sent.append)
    assert sent[-1][0] in ("error", "done")
