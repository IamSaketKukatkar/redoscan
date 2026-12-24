"""Scan files and folders: walk safely, extract regexes, analyse, confirm.

The work is done in three passes so the slow part can run in parallel:

1. read every file and collect regex occurrences (``source.py``);
2. run the static analysis once per *distinct* (pattern, flags, mode);
3. confirm the flagged ones in a small pool of sandbox processes.
"""

from __future__ import annotations

import fnmatch
import io
import os
import queue
import threading
import time
import tokenize
from dataclasses import dataclass, field

from redoscan import confirm, engine, source
from redoscan.sandbox import Sandbox

DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".eggs",
}
SOURCE_SUFFIXES = (".py", ".pyw", ".pyi")


class ScanError(Exception):
    """A problem with the scan request itself (for example a path that does not exist)."""


@dataclass(slots=True)
class Finding:
    file: str  # path as shown to the user, with forward slashes
    occurrence: source.Occurrence
    result: engine.RegexResult

    @property
    def suppressed(self) -> bool:
        marks = self.occurrence.suppressed
        return marks is not None and (not marks or (self.result.rule or "") in marks)


@dataclass(slots=True)
class ScanReport:
    roots: list[str]
    findings: list[Finding] = field(default_factory=list)  # flagged regexes only
    skipped_files: list[tuple[str, str]] = field(default_factory=list)  # (path, reason)
    files_scanned: int = 0
    bytes_scanned: int = 0
    regexes: int = 0  # occurrences found
    distinct: int = 0  # distinct (pattern, flags, mode)
    dynamic: int = 0  # regex calls with a non-literal pattern
    unanalysed: int = 0  # occurrences skipped (invalid or too large)
    static_seconds: float = 0.0
    confirm_seconds: float = 0.0
    total_seconds: float = 0.0
    confirmed_dynamically: bool = True

    def active(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed]

    def count(self, status: str | None = None, rule: str | None = None) -> int:
        return sum(
            1
            for f in self.active()
            if (status is None or f.result.status == status) and (rule is None or f.result.rule == rule)
        )


def _display(path: str) -> str:
    return path.replace(os.sep, "/")


def iter_files(roots: list[str], excludes: list[str], report: ScanReport):
    """Yield (real path, display path) for every Python file under the roots.

    Symbolic links are never followed out of the tree: a linked folder is not
    entered at all, and a linked file is read only if it resolves to a place
    inside the root being scanned.
    """
    seen: set[str] = set()
    for root in roots:
        if not os.path.lexists(root):
            raise ScanError(f"path does not exist: {root}")
        if os.path.isfile(root):
            real = os.path.realpath(root)
            if real not in seen:
                seen.add(real)
                yield root, _display(root)
            continue
        if not os.path.isdir(root):
            raise ScanError(f"not a file or folder: {root}")
        real_root = os.path.realpath(root)
        for folder, dirs, files in os.walk(root, followlinks=False, onerror=None):
            kept = []
            for d in sorted(dirs):
                full = os.path.join(folder, d)
                if d in SKIP_DIRS or _excluded(full, d, excludes):
                    continue
                if os.path.islink(full):
                    report.skipped_files.append((_display(full), "symbolic link to a folder (not followed)"))
                    continue
                kept.append(d)
            dirs[:] = kept
            for name in sorted(files):
                if not name.endswith(SOURCE_SUFFIXES):
                    continue
                full = os.path.join(folder, name)
                if _excluded(full, name, excludes):
                    continue
                real = os.path.realpath(full)
                if os.path.islink(full):
                    try:
                        inside = os.path.commonpath([real_root, real]) == real_root
                    except ValueError:  # different drives on Windows
                        inside = False
                    if not inside:
                        report.skipped_files.append(
                            (_display(full), "symbolic link that points outside the scanned folder")
                        )
                        continue
                if real in seen:
                    continue
                seen.add(real)
                yield full, _display(full)


def _excluded(full: str, name: str, patterns: list[str]) -> bool:
    shown = _display(full)
    return any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(shown, p) for p in patterns)


def read_source(path: str, max_bytes: int) -> tuple[str | None, str | None, int]:
    """Read one source file. Returns (text, reason it was skipped, bytes read)."""
    if os.path.isdir(path):  # on Windows, opening a folder raises PermissionError
        return None, "is a folder", 0
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except FileNotFoundError:
        return None, "file not found", 0
    except PermissionError:
        return None, "permission denied", 0
    except OSError as exc:
        return None, f"could not be read ({exc.strerror or type(exc).__name__})", 0
    if len(data) > max_bytes:
        return None, f"larger than {max_bytes} bytes", 0
    if b"\x00" in data[:8192]:
        return None, "binary file", len(data)
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        text = data.decode(encoding)
    except (SyntaxError, UnicodeDecodeError, LookupError):
        return None, "not valid text in its declared encoding", len(data)
    return text, None, len(data)


def _confirm_all(
    results: list[engine.RegexResult], settings: confirm.Settings, jobs: int, progress=None
) -> None:
    """Confirm every flagged result using ``jobs`` sandbox processes."""
    todo: queue.SimpleQueue = queue.SimpleQueue()
    pending = [r for r in results if r.flagged]
    for r in pending:
        todo.put(r)
    done = 0
    lock = threading.Lock()
    stop = threading.Event()

    def work() -> None:
        nonlocal done
        with Sandbox(step_timeout=settings.step_timeout) as sandbox:
            while not stop.is_set():
                try:
                    item = todo.get_nowait()
                except queue.Empty:
                    return
                try:
                    engine.finish(item, sandbox, settings)
                except Exception as exc:  # a bug here must not lose the other results
                    item.status = "unconfirmed"
                    item.level = "note"
                    item.message = f"confirmation failed: {type(exc).__name__}: {exc}"
                with lock:
                    done += 1
                    if progress is not None:
                        progress(done, len(pending))

    threads = [threading.Thread(target=work, daemon=True) for _ in range(max(1, min(jobs, len(pending))))]
    try:
        for t in threads:
            t.start()
        for t in threads:
            while t.is_alive():
                t.join(0.2)
    except KeyboardInterrupt:
        stop.set()
        raise


def scan_paths(
    roots: list[str],
    *,
    excludes: list[str] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    settings: confirm.Settings | None = None,
    jobs: int = 2,
    dynamic: bool = True,
    progress=None,
) -> ScanReport:
    """Scan files and folders and return a report."""
    started = time.perf_counter()
    report = ScanReport(roots=[_display(r) for r in roots], confirmed_dynamically=dynamic)
    settings = settings or confirm.Settings()
    cache: dict[tuple, engine.RegexResult] = {}
    placed: list[tuple[str, source.Occurrence, tuple]] = []
    for path, shown in iter_files(roots, excludes or [], report):
        text, reason, size = read_source(path, max_file_bytes)
        if text is None:
            report.skipped_files.append((shown, reason or "unreadable"))
            continue
        scan = source.scan_source(text, shown)
        if scan.error:
            report.skipped_files.append((shown, scan.error))
            continue
        report.files_scanned += 1
        report.bytes_scanned += size
        report.dynamic += scan.dynamic
        for occ in scan.occurrences:
            key = (occ.pattern, occ.flags, occ.mode)
            if key not in cache:
                t0 = time.perf_counter()
                cache[key] = engine.static_check(occ.pattern, occ.flags, occ.mode)
                report.static_seconds += time.perf_counter() - t0
            placed.append((shown, occ, key))
    report.regexes = len(placed)
    report.distinct = len(cache)
    if dynamic:
        t0 = time.perf_counter()
        _confirm_all(list(cache.values()), settings, jobs, progress)
        report.confirm_seconds = time.perf_counter() - t0
    for shown, occ, key in placed:
        result = cache[key]
        if result.status == "skipped":
            report.unanalysed += 1
        elif result.flagged:
            report.findings.append(Finding(shown, occ, result))
    report.total_seconds = time.perf_counter() - started
    return report
