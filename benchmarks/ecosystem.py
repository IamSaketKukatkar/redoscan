"""Scan the Python standard library and the downloaded PyPI packages, and count.

Usage:
    python benchmarks/ecosystem.py --stdlib --pypi PYPI_FOLDER --out results.json --private PRIVATE.json

``--out`` gets totals only (safe to publish). ``--private`` gets every
confirmed finding with its package, file, pattern and attack string; that file
must stay out of the repository, because a confirmed finding in someone
else's package should be reported to its maintainers before anyone else sees
it.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import sysconfig
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from redoscan import __version__, confirm, scanner
from redoscan.reports import json_out

EXCLUDES = ["test", "tests", "idle_test", "site-packages", "testing"]


def scan(root: str, jobs: int, settings: confirm.Settings) -> scanner.ScanReport:
    return scanner.scan_paths([root], excludes=EXCLUDES, jobs=jobs, settings=settings)


def totals(reports: list[scanner.ScanReport]) -> dict:
    out = {
        "files_scanned": sum(r.files_scanned for r in reports),
        "megabytes_scanned": round(sum(r.bytes_scanned for r in reports) / 1e6, 1),
        "regex_uses": sum(r.regexes for r in reports),
        "distinct_regexes": sum(r.distinct for r in reports),
        "non_literal_patterns_not_analysed": sum(r.dynamic for r in reports),
        "invalid_or_too_large": sum(r.unanalysed for r in reports),
        "flagged_by_static_analysis": sum(len(r.active()) for r in reports),
        "confirmed_exponential": sum(r.count("exponential") for r in reports),
        "confirmed_polynomial": sum(r.count("polynomial", "RDS002") for r in reports),
        "confirmed_quadratic_search": sum(r.count("polynomial", "RDS003") for r in reports),
        "not_confirmed": sum(r.count("unconfirmed") for r in reports),
        "files_skipped": sum(len(r.skipped_files) for r in reports),
        "static_seconds": round(sum(r.static_seconds for r in reports), 2),
        "confirm_seconds": round(sum(r.confirm_seconds for r in reports), 1),
    }
    out["confirmed_total"] = (
        out["confirmed_exponential"] + out["confirmed_polynomial"] + out["confirmed_quadratic_search"]
    )
    slowest = None
    for r in reports:
        for f in r.active():
            c = f.result.confirmation
            if f.result.confirmed and c and c.slowest:
                key = (c.timed_out, c.slowest[1] / max(1, c.slowest[0]))
                if slowest is None or key > slowest[0]:
                    slowest = (key, f.result.status, c.slowest[0], c.slowest[1], c.timed_out, c.degree)
    if slowest:
        out["slowest_example"] = {
            "kind": slowest[1],
            "input_characters": slowest[2],
            "seconds": round(slowest[3], 3),
            "killed_at_timeout": slowest[4],
        }
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stdlib", action="store_true")
    parser.add_argument("--pypi", metavar="FOLDER")
    parser.add_argument("--out", required=True)
    parser.add_argument("--private", required=True)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args(argv)
    settings = confirm.Settings()
    public: dict = {
        "tool": f"redoscan {__version__}",
        "date": time.strftime("%Y-%m-%d"),
        "python": platform.python_version(),
        "machine": f"{platform.system()} {platform.machine()}",
        "settings": {
            "max_length": settings.max_length,
            "step_timeout": settings.step_timeout,
            "jobs": args.jobs,
        },
        "excluded_folders": EXCLUDES,
    }
    private: dict = {"findings": []}

    def keep(group: str, report: scanner.ScanReport) -> None:
        for item in json_out.scan_dict(report)["findings"]:
            if item["status"] in ("exponential", "polynomial") and not item["suppressed"]:
                item["group"] = group
                private["findings"].append(item)

    if args.stdlib:
        root = sysconfig.get_paths()["stdlib"]
        report = scan(root, args.jobs, settings)
        public["stdlib"] = totals([report])
        keep("stdlib", report)
        print("stdlib", public["stdlib"], flush=True)
    if args.pypi:
        with open(os.path.join(args.pypi, "manifest.json"), encoding="utf-8") as handle:
            manifest = json.load(handle)
        reports = []
        with_confirmed = 0
        for record in manifest["packages"]:
            root = os.path.join(args.pypi, f"{record['name']}-{record['version']}")
            report = scan(root, args.jobs, settings)
            reports.append(report)
            keep(f"{record['name']} {record['version']}", report)
            errors = report.count("exponential") + report.count("polynomial", "RDS002")
            with_confirmed += 1 if errors else 0
            print(record["name"], report.regexes, len(report.active()), errors, flush=True)
        public["pypi_top"] = totals(reports)
        public["pypi_top"]["packages_scanned"] = len(reports)
        public["pypi_top"]["packages_with_a_confirmed_error"] = with_confirmed
        public["pypi_top"]["package_list_fetched"] = manifest["fetched"]
    for path, data in ((args.out, public), (args.private, private)):
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=1)
            handle.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
