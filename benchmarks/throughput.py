"""Measure how many regexes per second the static analysis handles.

Usage:  python benchmarks/throughput.py FOLDER [FOLDER ...]

Collects every distinct regex literal in the Python files under the folders
(the same extraction the scanner uses), then times ``engine.static_check`` on
all of them: parsing, NFA construction, ambiguity search and attack-string
synthesis. Dynamic confirmation is not included: its cost is set by the
timeouts, not by the tool.
"""

from __future__ import annotations

import os
import platform
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from redoscan import charset, engine, scanner, source

EXCLUDES = ["test", "tests", "idle_test", "site-packages", "testing"]


def main(argv: list[str] | None = None) -> int:
    roots = (argv if argv is not None else sys.argv[1:]) or []
    if not roots:
        print(__doc__)
        return 2
    report = scanner.ScanReport(roots=roots)
    seen = {}
    files = 0
    size = 0
    t0 = time.perf_counter()
    for path, _ in scanner.iter_files(roots, EXCLUDES, report):
        text, _, nbytes = scanner.read_source(path, scanner.DEFAULT_MAX_FILE_BYTES)
        if text is None:
            continue
        files += 1
        size += nbytes
        for occ in source.scan_source(text).occurrences:
            seen.setdefault((occ.pattern, occ.flags, occ.mode), None)
    extract_wall = time.perf_counter() - t0
    # Build the Unicode tables for \w, \d and \s first: a one-off cost of a fraction of a second.
    charset.unicode_word(), charset.unicode_digit(), charset.unicode_space()
    w0, c0 = time.perf_counter(), time.process_time()
    flagged = 0
    slowest = 0.0
    for pattern, flags, mode in seen:
        result = engine.static_check(pattern, flags, mode)
        flagged += result.flagged
        slowest = max(slowest, result.static_seconds)
    wall, cpu = time.perf_counter() - w0, time.process_time() - c0
    n = len(seen)
    print(f"python {platform.python_version()} on {platform.system()} {platform.machine()}")
    print(f"files read: {files} ({size / 1e6:.1f} MB) in {extract_wall:.1f} s wall")
    print(f"distinct regexes: {n}, flagged by the static analysis: {flagged}")
    print(f"static analysis: {cpu:.2f} s CPU, {wall:.2f} s wall")
    print(f"throughput: {n / cpu:.0f} regexes per CPU-second ({n / wall:.0f} per wall-second)")
    print(f"slowest single regex: {slowest * 1000:.0f} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
