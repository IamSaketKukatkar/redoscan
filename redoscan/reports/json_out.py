"""JSON output."""

from __future__ import annotations

import json

from redoscan import __version__
from redoscan.engine import RegexResult
from redoscan.reports import result_dict
from redoscan.scanner import ScanReport


def scan_dict(report: ScanReport) -> dict:
    findings = []
    for f in report.findings:
        item = {
            "file": f.file,
            "line": f.occurrence.line,
            "column": f.occurrence.col,
            "call": f.occurrence.call,
            "suppressed": f.suppressed,
            **result_dict(f.result),
        }
        item["notes"] = [*item["notes"], *f.occurrence.notes]
        findings.append(item)
    return {
        "tool": "redoscan",
        "version": __version__,
        "roots": report.roots,
        "summary": {
            "files_scanned": report.files_scanned,
            "bytes_scanned": report.bytes_scanned,
            "regex_uses": report.regexes,
            "distinct_regexes": report.distinct,
            "non_literal_patterns": report.dynamic,
            "not_analysed": report.unanalysed,
            "flagged": len(report.active()),
            "confirmed_exponential": report.count("exponential"),
            "confirmed_polynomial": report.count("polynomial", "RDS002"),
            "confirmed_quadratic_search": report.count("polynomial", "RDS003"),
            "unconfirmed": report.count("unconfirmed"),
            "suppressed": len(report.findings) - len(report.active()),
            "measured": report.confirmed_dynamically,
            "static_seconds": round(report.static_seconds, 4),
            "confirm_seconds": round(report.confirm_seconds, 4),
            "total_seconds": round(report.total_seconds, 4),
        },
        "findings": findings,
        "skipped_files": [{"file": p, "reason": r} for p, r in report.skipped_files],
    }


def render_scan(report: ScanReport) -> str:
    return json.dumps(scan_dict(report), indent=2, ensure_ascii=True) + "\n"


def render_check(result: RegexResult) -> str:
    return (
        json.dumps(
            {"tool": "redoscan", "version": __version__, **result_dict(result)}, indent=2, ensure_ascii=True
        )
        + "\n"
    )
