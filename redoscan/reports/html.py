"""Self-contained HTML report.

Safety rules: every value is escaped with ``html.escape`` (patterns and file
names come from the scanned code and could contain markup); the page has no
scripts at all; a Content-Security-Policy meta tag allows only the one inline
stylesheet, by its SHA-256 hash; the only link is a fixed https URL.
"""

from __future__ import annotations

import base64
import hashlib
import html

from redoscan import __version__
from redoscan.engine import RULES
from redoscan.reports import flag_names, show_pattern
from redoscan.scanner import Finding, ScanReport

_CSS = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#59636e;--line:#d1d9e0;--card:#f6f8fa;
--error:#cf222e;--warning:#9a6700;--note:#0969da}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;
--line:#3d444d;--card:#151b23;--error:#f85149;--warning:#d29922;--note:#4493f8}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px}h1{font-size:24px;margin:0 0 4px}
h2{font-size:18px;margin:28px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}
.muted{color:var(--muted)}.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 16px;min-width:110px}
.card b{display:block;font-size:22px;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:14px}.tw{overflow-x:auto}
th,td{text-align:left;vertical-align:top;overflow-wrap:anywhere;padding:8px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600}
code{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all;white-space:pre-wrap}
.sev{font-weight:700;text-transform:uppercase;font-size:12px}
.error{color:var(--error)}.warning{color:var(--warning)}.note{color:var(--note)}
a{color:var(--note)}footer{margin:32px 0 8px;font-size:13px}
""".strip()

_TITLES = {"error": "Errors", "warning": "Warnings", "note": "Not confirmed"}


def csp() -> str:
    digest = base64.b64encode(hashlib.sha256(_CSS.encode("utf-8")).digest()).decode("ascii")
    return (
        "default-src 'none'; "
        f"style-src 'sha256-{digest}'; "
        "img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none'"
    )


def e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _row(f: Finding) -> str:
    r = f.result
    c = r.confirmation
    flags = f'<div class="muted">flags: {e(" | ".join(flag_names(r.flags)))}</div>' if r.flags else ""
    attack = ""
    if c is not None and c.attack is not None:
        attack = f'<div class="muted">attack: <code>{e(c.attack.describe())}</code></div>'
    measured = "&ndash;"
    if c is not None and c.slowest:
        length, seconds = c.slowest
        took = f"&gt; {seconds:.1f} s (killed)" if c.timed_out else f"{seconds:.3f} s"
        growth = ""
        if c.status == "exponential":
            growth = f'<div class="muted">&times;{e(c.factor)} per repetition</div>'
        elif c.status == "polynomial":
            growth = f'<div class="muted">degree {e(c.degree)}</div>'
        measured = f"{e(length)} chars: {took}{growth}"
    return (
        "<tr>"
        f'<td><span class="sev {e(r.level)}">{e(r.level)}</span><div class="muted">{e(r.rule)}</div></td>'
        f"<td><code>{e(show_pattern(r, 400))}</code>{flags}{attack}</td>"
        f"<td>{e(r.message)}</td>"
        f"<td>{measured}</td>"
        f'<td><code>{e(f.file)}:{e(f.occurrence.line)}</code><div class="muted">{e(f.occurrence.call)}</div></td>'
        "</tr>"
    )


def render(report: ScanReport) -> str:
    active = report.active()
    cards = [
        ("error", "Exponential", report.count("exponential")),
        ("error", "Polynomial", report.count("polynomial", "RDS002")),
        ("warning", "Quadratic search", report.count("polynomial", "RDS003")),
        ("note", "Not confirmed", report.count("unconfirmed")),
    ]
    card_html = "".join(
        f'<div class="card"><span class="sev {k}">{e(t)}</span><b>{e(v)}</b></div>' for k, t, v in cards
    )
    sections = []
    for level in ("error", "warning", "note"):
        items = [f for f in active if f.result.level == level]
        if not items:
            continue
        items.sort(key=lambda f: (f.file, f.occurrence.line))
        rows = "".join(_row(f) for f in items)
        sections.append(
            f'<h2 class="{level}">{e(_TITLES[level])} ({len(items)})</h2>'
            "<div class=tw><table><thead><tr><th>Level</th><th>Pattern</th><th>Problem</th>"
            "<th>Measured</th><th>Where</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div>"
        )
    if not sections:
        sections.append("<p>No findings.</p>")
    skipped = ""
    if report.skipped_files:
        rows = "".join(
            f"<tr><td><code>{e(p)}</code></td><td>{e(r)}</td></tr>" for p, r in report.skipped_files[:200]
        )
        skipped = (
            f"<h2>Skipped files ({len(report.skipped_files)})</h2>"
            f"<div class=tw><table><thead><tr><th>File</th><th>Reason</th></tr></thead><tbody>{rows}</tbody></table></div>"
        )
    rules = "".join(f"<li><b>{e(k)}</b> {e(v[1])}: {e(v[2])}</li>" for k, v in RULES.items())
    measured = "" if report.confirmed_dynamically else " Static analysis only: nothing was measured."
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{e(csp())}">'
        '<meta name="referrer" content="no-referrer">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>redoscan report</title>"
        f"<style>{_CSS}</style></head><body><main>"
        "<h1>redoscan report</h1>"
        f'<p class="muted">Generated by redoscan {e(__version__)}. {e(report.files_scanned)} files, '
        f"{e(report.regexes)} regex uses, {e(report.distinct)} distinct, "
        f"{e(report.dynamic)} with a non-literal pattern (not analysed).{e(measured)}</p>"
        f'<p class="muted">Scanned: {e(", ".join(report.roots))}</p>'
        f'<div class="cards">{card_html}</div>'
        + "".join(sections)
        + skipped
        + f"<h2>What the rules mean</h2><ul>{rules}</ul>"
        '<footer class="muted">A finding is an error or a warning only when the attack string was '
        "timed against the real <code>re</code> engine and the slowdown was measured. "
        '<a href="https://github.com/IamSaketKukatkar/redoscan" rel="noopener noreferrer">redoscan</a></footer>'
        "</main></body></html>\n"
    )
