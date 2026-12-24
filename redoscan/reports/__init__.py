"""Report writers: terminal text, JSON, SARIF 2.1.0 and HTML."""

from __future__ import annotations

from redoscan.engine import RegexResult

FLAG_LETTERS = (
    (2, "IGNORECASE"),
    (4, "LOCALE"),
    (8, "MULTILINE"),
    (16, "DOTALL"),
    (32, "UNICODE"),
    (64, "VERBOSE"),
    (256, "ASCII"),
)


def flag_names(flags: int) -> list[str]:
    return [name for bit, name in FLAG_LETTERS if flags & bit]


def show_pattern(result: RegexResult, limit: int = 0) -> str:
    """The pattern as a Python literal, optionally shortened for tables."""
    text = repr(result.pattern.encode("latin-1")) if result.is_bytes else repr(result.pattern)
    if limit and len(text) > limit:
        text = text[: limit - 3] + "..."
    return text


def result_dict(result: RegexResult) -> dict:
    """A JSON-ready description of one regex result (shared by JSON, SARIF and HTML)."""
    c = result.confirmation
    data: dict = {
        "pattern": result.pattern,
        "bytes": result.is_bytes,
        "flags": flag_names(result.flags),
        "mode": result.mode,
        "status": result.status,
        "rule": result.rule,
        "level": result.level,
        "message": result.message,
        "predicted": result.static_kind,
        "nfa_positions": result.positions,
        "notes": list(result.notes),
    }
    if c is not None and c.attack is not None:
        data["attack"] = {
            "prefix": c.attack.prefix,
            "pump": c.attack.pump,
            "suffix": c.attack.suffix,
            "formula": c.attack.describe(),
        }
        data["measured"] = {
            "degree": c.degree,
            "factor_per_pump": c.factor,
            "r_squared": c.r2,
            "slowest_length": c.slowest[0] if c.slowest else None,
            "slowest_seconds": round(c.slowest[1], 6) if c.slowest else None,
            "timed_out": c.timed_out,
            "points": [[n, length, round(t, 7)] for n, length, t, _ in c.points],
        }
    elif result.attacks:
        a = result.attacks[0]
        data["attack"] = {"prefix": a.prefix, "pump": a.pump, "suffix": a.suffix, "formula": a.describe()}
    return data
