"""The whole check for one regex: parse, analyse, build attacks, confirm.

``static_check`` does everything that needs no child process and is fast
(well under a millisecond for a typical pattern). ``finish`` adds the dynamic
confirmation. Keeping the two apart lets the scanner analyse every regex
first and then confirm only the suspicious ones, in parallel.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from redoscan import ambiguity, attack, confirm, nfa
from redoscan import parser as rp
from redoscan.sandbox import Sandbox

MODES = ("search", "match", "fullmatch")

RULES = {
    "RDS001": (
        "exponential-backtracking",
        "Regular expression with exponential backtracking",
        "Two different loops can read the same text (for example a quantifier inside a quantifier). "
        "On a crafted input the matching time doubles with every extra character.",
    ),
    "RDS002": (
        "polynomial-backtracking",
        "Regular expression with polynomial backtracking",
        "Two loops in a row can read the same text (for example \\d+\\d+). "
        "On a crafted input the matching time grows with the square or cube of the input length.",
    ),
    "RDS003": (
        "quadratic-search",
        "Unanchored search that rescans the input (quadratic)",
        "The pattern is used unanchored and starts with a loop that can fail late, so the engine "
        "rescans the rest of the input from every start position. Time grows with the square of the input length.",
    ),
}


@dataclass(slots=True)
class RegexResult:
    pattern: str
    is_bytes: bool
    flags: int
    mode: str
    status: str = "safe"  # safe, exponential, polynomial, unconfirmed, skipped
    rule: str | None = None
    level: str = "none"  # error, warning, note, none
    message: str = ""
    static_kind: str | None = None  # what the analysis predicted
    via_search: bool = False
    degree_hint: int = 1
    notes: list[str] = field(default_factory=list)
    attacks: list[attack.Attack] = field(default_factory=list)
    confirmation: confirm.Confirmation | None = None
    analysis: ambiguity.Analysis | None = None
    positions: int = 0
    static_seconds: float = 0.0

    @property
    def confirmed(self) -> bool:
        return self.status in ("exponential", "polynomial")

    @property
    def flagged(self) -> bool:
        """True when the static analysis found a possible problem (confirmed or not)."""
        return self.static_kind is not None


def static_check(
    pattern: str | bytes, flags: int = 0, mode: str = "search", budget: int = ambiguity.DEFAULT_BUDGET
):
    """Parse and analyse one pattern without running it."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    is_bytes = isinstance(pattern, (bytes, bytearray))
    text = bytes(pattern).decode("latin-1") if is_bytes else pattern
    result = RegexResult(pattern=text, is_bytes=is_bytes, flags=int(flags), mode=mode)
    started = time.perf_counter()
    try:
        parsed = rp.parse(pattern, flags)
    except rp.RegexSyntaxError as exc:
        result.status = "skipped"
        result.message = f"not a valid Python regular expression: {exc}"
        result.static_seconds = time.perf_counter() - started
        return result
    if not parsed.has_unbounded and parsed.max_bounded <= nfa.ANALYSIS_OPTIONAL_CAP:
        # No loop at all: the match time is bounded by a constant times the input length.
        result.message = "no unbounded repetition"
        result.static_seconds = time.perf_counter() - started
        return result
    try:
        analysis = ambiguity.analyse(parsed, search=(mode == "search"), budget=budget)
    except nfa.TooLarge as exc:
        result.status = "skipped"
        result.message = f"too large to analyse: {exc}"
        result.static_seconds = time.perf_counter() - started
        return result
    result.analysis = analysis
    result.positions = analysis.positions
    result.notes = list(analysis.notes)
    result.degree_hint = analysis.degree_hint
    if analysis.witnesses:
        first = analysis.witnesses[0]
        result.static_kind = first.kind
        result.via_search = all(w.via_search for w in analysis.witnesses)
        result.attacks = attack.candidates(parsed, analysis, mode)
        _set_unconfirmed(result, "not measured")
    else:
        result.message = "no ambiguity found"
    result.static_seconds = time.perf_counter() - started
    return result


def _set_unconfirmed(result: RegexResult, why: str) -> None:
    result.status = "unconfirmed"
    result.level = "note"
    if result.static_kind == "exponential":
        result.rule = "RDS001"
    else:
        result.rule = "RDS003" if result.via_search else "RDS002"
    result.message = f"possible {result.static_kind} backtracking, not confirmed ({why})"


def finish(result: RegexResult, sandbox: Sandbox, settings: confirm.Settings) -> RegexResult:
    """Confirm a flagged result by timing the real engine. Does nothing for safe results."""
    if not result.flagged or not result.attacks:
        if result.flagged:
            _set_unconfirmed(result, "no attack string could be built")
        return result
    c = confirm.confirm(
        sandbox, result.pattern, result.is_bytes, result.flags, result.mode, result.attacks, settings
    )
    result.confirmation = c
    if c.status == "exponential":
        result.status = "exponential"
        result.rule = "RDS001"
        result.level = "error"
        length, seconds = c.slowest
        took = f"more than {seconds:.1f} s (killed)" if c.timed_out else f"{seconds:.2f} s"
        result.message = (
            f"exponential backtracking confirmed: a {length}-character input took {took}; {c.reason}"
        )
    elif c.status == "polynomial":
        result.status = "polynomial"
        search_only = c.attack.witness.kind == "polynomial" and c.attack.witness.via_search and c.degree < 2.5
        result.rule = "RDS003" if search_only else "RDS002"
        result.level = "warning" if search_only else "error"
        length, seconds = c.slowest
        took = f"more than {seconds:.1f} s (killed)" if c.timed_out else f"{seconds:.2f} s"
        what = "quadratic rescan in unanchored search" if search_only else "polynomial backtracking"
        result.message = (
            f"{what} confirmed: a {length}-character input took {took}; measured degree {c.degree:.1f}"
        )
    else:
        _set_unconfirmed(result, c.reason)
    return result


def check(
    pattern: str | bytes,
    flags: int = 0,
    mode: str = "search",
    *,
    settings: confirm.Settings | None = None,
    sandbox: Sandbox | None = None,
    dynamic: bool = True,
) -> RegexResult:
    """Check one regex completely. Starts (and stops) a sandbox if none is given."""
    result = static_check(pattern, flags, mode)
    if not dynamic or not result.flagged:
        return result
    settings = settings or confirm.Settings()
    if sandbox is not None:
        return finish(result, sandbox, settings)
    with Sandbox(step_timeout=settings.step_timeout) as own:
        return finish(result, own, settings)
