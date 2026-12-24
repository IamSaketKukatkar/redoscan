"""Plain terminal output."""

from __future__ import annotations

from redoscan import __version__
from redoscan.engine import RULES, RegexResult
from redoscan.reports import flag_names, show_pattern
from redoscan.scanner import ScanReport

_ORDER = {"error": 0, "warning": 1, "note": 2, "none": 3}


def _attack_lines(result: RegexResult, indent: str) -> list[str]:
    c = result.confirmation
    lines = []
    attack = (
        c.attack
        if c is not None and c.attack is not None
        else (result.attacks[0] if result.attacks else None)
    )
    if attack is not None:
        lines.append(f"{indent}attack:  {attack.describe()}")
    if c is not None and c.confirmed and c.slowest:
        length, seconds = c.slowest
        took = f"> {seconds:.1f} s, killed" if c.timed_out else f"{seconds:.3f} s"
        growth = f"x{c.factor:g} per repetition" if c.status == "exponential" else f"degree {c.degree:.1f}"
        lines.append(f"{indent}measured: {length} characters -> {took} ({growth})")
    return lines


def render_scan(report: ScanReport, show_unconfirmed: bool = False, max_width: int = 100) -> str:
    out = []
    mode = "" if report.confirmed_dynamically else " (static only, nothing measured)"
    out.append(
        f"redoscan {__version__}: {report.files_scanned} file(s), {report.regexes} regex use(s), "
        f"{report.distinct} distinct{mode} ({report.total_seconds:.2f} s)"
    )
    active = sorted(report.active(), key=lambda f: (_ORDER[f.result.level], f.file, f.occurrence.line))
    shown = [f for f in active if f.result.confirmed or show_unconfirmed or not report.confirmed_dynamically]
    last_level = None
    titles = {"error": "ERROR", "warning": "WARNING", "note": "NOTE (not confirmed)"}
    for f in shown:
        r = f.result
        if r.level != last_level:
            out.append("")
            out.append(
                f"{titles.get(r.level, r.level.upper())} ({sum(1 for x in shown if x.result.level == r.level)})"
            )
            last_level = r.level
        flags = " flags=" + "|".join(flag_names(r.flags)) if r.flags else ""
        out.append(
            f"  {f.file}:{f.occurrence.line}:{f.occurrence.col}  {r.rule} {RULES[r.rule][0]}  [{f.occurrence.call}]"
        )
        out.append(f"      pattern: {show_pattern(r, max_width)}{flags}")
        out.append(f"      {r.message}")
        out.extend(_attack_lines(r, "      "))
    suppressed = len(report.findings) - len(active)
    out.append("")
    summary = (
        f"Summary: {report.count('exponential')} exponential, "
        f"{report.count('polynomial', 'RDS002')} polynomial, "
        f"{report.count('polynomial', 'RDS003')} quadratic-search, "
        f"{report.count('unconfirmed')} not confirmed"
    )
    if suppressed:
        summary += f", {suppressed} suppressed"
    out.append(summary)
    details = []
    if report.dynamic:
        details.append(f"{report.dynamic} regex call(s) with a non-literal pattern were not analysed")
    if report.unanalysed:
        details.append(f"{report.unanalysed} pattern(s) were invalid or too large to analyse")
    if report.skipped_files:
        details.append(f"{len(report.skipped_files)} file(s) skipped")
    if report.count("unconfirmed") and not show_unconfirmed and report.confirmed_dynamically:
        details.append("use --show-unconfirmed to list the unconfirmed ones")
    for d in details:
        out.append(f"  note: {d}")
    for path, reason in report.skipped_files[:20]:
        out.append(f"  skipped {path}: {reason}")
    if len(report.skipped_files) > 20:
        out.append(f"  ... and {len(report.skipped_files) - 20} more skipped files")
    return "\n".join(out) + "\n"


def render_check(result: RegexResult) -> str:
    out = [f"pattern: {show_pattern(result)}"]
    flags = "|".join(flag_names(result.flags)) or "none"
    out.append(f"mode:    {result.mode}   flags: {flags}")
    verdict = {
        "safe": "SAFE",
        "exponential": "VULNERABLE (exponential, confirmed)",
        "polynomial": "VULNERABLE (polynomial, confirmed)",
        "unconfirmed": "NOT CONFIRMED",
        "skipped": "SKIPPED",
    }[result.status]
    rule = f"  [{result.rule}]" if result.rule else ""
    out.append(f"result:  {verdict}{rule}")
    out.append(f"         {result.message}")
    out.extend(_attack_lines(result, "  "))
    for note in result.notes:
        out.append(f"  note: {note}")
    return "\n".join(out) + "\n"
