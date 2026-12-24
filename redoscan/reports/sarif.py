"""SARIF 2.1.0 output for GitHub code scanning and other SARIF viewers.

One rule per kind of problem (RDS001 to RDS003) and one result per finding.
Paths are written relative to the current folder with forward slashes so that
an alert lands on the right line of a pull request. Suppressed findings are
kept, marked with a SARIF ``suppressions`` entry, which is how GitHub expects
"dismissed in source" results.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.parse

from redoscan import __version__
from redoscan.engine import RULES
from redoscan.reports import show_pattern
from redoscan.scanner import Finding, ScanReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/IamSaketKukatkar/redoscan"
_SECURITY_SEVERITY = {"RDS001": "7.5", "RDS002": "5.3", "RDS003": "3.1"}
_DEFAULT_LEVEL = {"RDS001": "error", "RDS002": "error", "RDS003": "warning"}


def _uri(path: str) -> str:
    """A relative, forward-slash, percent-encoded path (absolute paths become file URIs)."""
    try:
        rel = os.path.relpath(path)
    except ValueError:  # a different drive on Windows
        rel = path
    if rel.startswith(".."):
        rel = os.path.abspath(path)
    rel = rel.replace(os.sep, "/").replace("\\", "/")
    quoted = urllib.parse.quote(rel, safe="/")
    if os.path.isabs(path) and rel == os.path.abspath(path).replace(os.sep, "/"):
        return "file:///" + quoted.lstrip("/")
    return quoted


def _result(f: Finding) -> dict:
    r = f.result
    c = r.confirmation
    text = f"{r.message}. Pattern: {show_pattern(r, 300)}"
    if c is not None and c.attack is not None and c.confirmed:
        text += f". Attack string: {c.attack.describe()}"
    fingerprint = hashlib.sha256(
        f"{r.rule}\0{r.pattern}\0{r.flags}\0{r.mode}".encode("utf-8", "surrogatepass")
    ).hexdigest()
    item = {
        "ruleId": r.rule,
        "level": r.level if r.level in ("error", "warning", "note") else "note",
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(f.file)},
                    "region": {
                        "startLine": max(1, f.occurrence.line),
                        "startColumn": max(1, f.occurrence.col),
                        "endLine": max(f.occurrence.line, f.occurrence.end_line, 1),
                    },
                }
            }
        ],
        "partialFingerprints": {"redoscanPattern/v1": fingerprint[:32]},
        "properties": {
            "status": r.status,
            "mode": r.mode,
            "confirmed": r.confirmed,
        },
    }
    if c is not None and c.confirmed:
        item["properties"]["measuredDegree"] = c.degree
        item["properties"]["slowestSeconds"] = round(c.slowest[1], 4) if c.slowest else None
        item["properties"]["slowestLength"] = c.slowest[0] if c.slowest else None
    if f.suppressed:
        item["suppressions"] = [{"kind": "inSource", "justification": "redoscan: ignore comment"}]
    return item


def build(report: ScanReport) -> dict:
    rules = []
    for rule_id, (name, short, full) in RULES.items():
        rules.append(
            {
                "id": rule_id,
                "name": "".join(part.capitalize() for part in name.split("-")),
                "shortDescription": {"text": short},
                "fullDescription": {"text": full},
                "helpUri": INFO_URI + "#what-the-rules-mean",
                "help": {
                    "text": full
                    + " Fix: remove the overlap between the loops, anchor the pattern, or limit the input length."
                },
                "defaultConfiguration": {"level": _DEFAULT_LEVEL[rule_id]},
                "properties": {
                    "tags": ["security", "external/cwe/cwe-1333", "performance"],
                    "security-severity": _SECURITY_SEVERITY[rule_id],
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "redoscan",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": rules,
                    }
                },
                "results": [_result(f) for f in report.findings if f.result.rule],
                "columnKind": "unicodeCodePoints",
            }
        ],
    }


def render(report: ScanReport) -> str:
    return json.dumps(build(report), indent=2, ensure_ascii=True) + "\n"
