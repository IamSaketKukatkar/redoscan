"""Measure redoscan against the labelled corpus in ``corpus.json``.

Usage:  python benchmarks/run_corpus.py [--out results.json] [--private full.json]

For every entry it runs the full check (static analysis, then timing of the
attack string against the real ``re`` engine) in the mode the source code uses,
and compares the outcome with the label. Two scores are reported:

* static: "did the ambiguity analysis flag it at all?"
* confirmed: "was a slowdown actually measured?" (what the tool reports as an
  error or warning)
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from redoscan import __version__, confirm, engine
from redoscan.sandbox import Sandbox

FLAG_BITS = {"I": 2, "L": 4, "M": 8, "S": 16, "U": 32, "X": 64, "A": 256}


def confusion(rows: list[dict], key: str) -> dict:
    tp = sum(1 for r in rows if r["label"] == "vulnerable" and r[key])
    fn = sum(1 for r in rows if r["label"] == "vulnerable" and not r[key])
    fp = sum(1 for r in rows if r["label"] == "safe" and r[key])
    tn = sum(1 for r in rows if r["label"] == "safe" and not r[key])
    return {
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "true_negatives": tn,
        "recall": round(tp / (tp + fn), 3) if tp + fn else None,
        "precision": round(tp / (tp + fp), 3) if tp + fp else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", help="write the summary and the per-entry rows here")
    parser.add_argument(
        "--private", help="write the unredacted rows here (keep this file out of the repository)"
    )
    args = parser.parse_args(argv)
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "corpus.json"), encoding="utf-8") as handle:
        entries = json.load(handle)["entries"]
    settings = confirm.Settings()
    rows = []
    started = time.perf_counter()
    with Sandbox(step_timeout=settings.step_timeout) as sandbox:
        for e in entries:
            flags = 0
            for letter in e["flags"]:
                flags |= FLAG_BITS[letter]
            flags &= ~32  # UNICODE is the default for str patterns
            result = engine.check(e["pattern"], flags, e["mode"], settings=settings, sandbox=sandbox)
            c = result.confirmation
            rows.append(
                {
                    "id": e["id"],
                    "label": e["label"],
                    "source_kind": e["source_kind"],
                    "reference": e["reference"],
                    "mode": e["mode"],
                    "status": result.status,
                    "rule": result.rule,
                    "flagged": result.flagged,
                    "confirmed": result.confirmed,
                    "confirmed_error": result.confirmed and result.rule in ("RDS001", "RDS002"),
                    "degree": c.degree if c and result.confirmed else None,
                    "slowest_length": c.slowest[0] if c and c.slowest and result.confirmed else None,
                    "slowest_seconds": round(c.slowest[1], 3)
                    if c and c.slowest and result.confirmed
                    else None,
                    "timed_out": bool(c and c.timed_out),
                    "message": result.message,
                }
            )
            print(f"{e['label']:10} {result.status:12} {result.rule or '-':7} {e['id']}", flush=True)
    summary = {
        "tool": f"redoscan {__version__}",
        "date": time.strftime("%Y-%m-%d"),
        "python": platform.python_version(),
        "machine": f"{platform.system()} {platform.machine()}",
        "entries": len(rows),
        "vulnerable": sum(1 for r in rows if r["label"] == "vulnerable"),
        "safe": sum(1 for r in rows if r["label"] == "safe"),
        "static": confusion(rows, "flagged"),
        "confirmed": confusion(rows, "confirmed"),
        "confirmed_error_level": confusion(rows, "confirmed_error"),
        "seconds": round(time.perf_counter() - started, 1),
    }
    print(json.dumps(summary, indent=1))
    if args.private:
        with open(args.private, "w", encoding="utf-8") as handle:
            json.dump({"summary": summary, "rows": rows}, handle, indent=1)
            handle.write("\n")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump({"summary": summary, "rows": [public_row(r) for r in rows]}, handle, indent=1)
            handle.write("\n")
    return 0


def public_row(row: dict) -> dict:
    """Hide which maintainers' fix is still slow.

    A regex labelled "safe" because it is a project's shipped fix, but on which a
    slowdown was measured, may be an unreported problem in that project. The
    public result file keeps the row (so the totals can be recomputed) but not
    its identity or measurements; those go to the maintainers first.
    """
    if row["label"] == "safe" and row["source_kind"] == "fix" and row["confirmed"]:
        kept = ("label", "source_kind", "status", "rule", "flagged", "confirmed", "confirmed_error")
        return {"id": "withheld (see README: responsible disclosure)", **{k: row[k] for k in kept}}
    return row


if __name__ == "__main__":
    sys.exit(main())
