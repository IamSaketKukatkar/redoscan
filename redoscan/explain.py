"""Human-readable explanations: the ambiguous path, and the backtracking-vs-linear race."""

from __future__ import annotations

import time

from redoscan import charset as cs
from redoscan import engine, nfa, pike
from redoscan import parser as rp
from redoscan.ambiguity import Witness
from redoscan.reports import flag_names, show_pattern
from redoscan.sandbox import Sandbox


def _label(result: engine.RegexResult, pc: int) -> str:
    inst = result.analysis.program.insts[pc]
    if inst.span == (-1, -1):
        return "<search restart: skip one character>"
    start, end = inst.span
    return f"{result.pattern[start:end]!r} at offset {start}"


def _path(result: engine.RegexResult, path: list[int]) -> str:
    return " -> ".join(_label(result, pc) for pc in path)


def _witness_lines(result: engine.RegexResult, number: int, w: Witness) -> list[str]:
    out = [f"witness {number}: {w.kind} ambiguity ({w.reason})"]
    out.append(f"  loop state:  {_label(result, w.pivot)}")
    if w.kind == "exponential":
        out.append(
            f"  the text {w.pump!r} can be read in two different ways, both starting and ending in that state:"
        )
        if w.paths[0] == w.paths[1]:
            out.append(f"    way 1: {_path(result, w.paths[0])}")
            out.append("    way 2: the same characters, but going round a different (outer) loop in between")
        else:
            out.append(f"    way 1: {_path(result, w.paths[0])}")
            out.append(f"    way 2: {_path(result, w.paths[1])}")
        out.append("  so n copies of that text can be read in at least 2**n ways")
    else:
        out.append(f"  second loop: {_label(result, w.second)}")
        out.append(f"  the text {w.pump!r} can be read three ways at once:")
        out.append(f"    stay in the first loop:  {_path(result, w.paths[0])}")
        out.append(f"    cross to the second:     {_path(result, w.paths[1])}")
        out.append(f"    stay in the second loop: {_path(result, w.paths[2])}")
        out.append("  so n copies can be split between the two loops in about n ways")
    out.append(f"  reach it with prefix {w.prefix!r}, then repeat {w.pump!r}")
    return out


def render_explain(result: engine.RegexResult, show_nfa: bool = False) -> str:
    out = [f"pattern: {show_pattern(result)}"]
    out.append(f"mode:    {result.mode}   flags: {'|'.join(flag_names(result.flags)) or 'none'}")
    if result.status == "skipped":
        out.append(f"skipped: {result.message}")
        return "\n".join(out) + "\n"
    if result.analysis is None:
        out.append(f"result:  no ambiguity possible ({result.message})")
        return "\n".join(out) + "\n"
    program = result.analysis.program
    out.append(
        f"NFA:     {len(program)} states, {result.positions} of them consume a character; "
        f"{result.analysis.work} product states explored"
    )
    for note in result.notes:
        out.append(f"approx:  {note}")
    if not result.analysis.witnesses:
        out.append(
            "result:  no ambiguity found: no input has more than one way through the NFA more than a fixed number of times"
        )
    for i, w in enumerate(result.analysis.witnesses[:3], 1):
        out.append("")
        out.extend(_witness_lines(result, i, w))
    extra = len(result.analysis.witnesses) - 3
    if extra > 0:
        out.append("")
        out.append(f"... and {extra} more witness(es)")
    if result.attacks:
        out.append("")
        out.append("attack strings to try (most promising first):")
        for a in result.attacks:
            hint = {True: " (still matches: unlikely to be slow)", False: "", None: " (not pre-checked)"}[
                a.oracle_matches
            ]
            out.append(f"  {a.describe()}{hint}")
    if result.confirmation is not None:
        out.append("")
        out.append(f"measured: {result.message}")
    if show_nfa:
        out.append("")
        out.append("NFA states:")
        for pc, inst in enumerate(program.insts):
            name = nfa.OP_NAMES[inst.op]
            if inst.op == nfa.CHAR:
                detail = cs.describe(inst.set)
            elif inst.op == nfa.SPLIT:
                detail = f"-> {inst.x} (first), {inst.y}"
            elif inst.op == nfa.JMP:
                detail = f"-> {inst.x}"
            elif inst.op in (nfa.SAVE, nfa.ASSERT):
                detail = str(inst.arg)
            else:
                detail = ""
            out.append(f"  {pc:4d} {name:6s} {detail}")
    return "\n".join(out) + "\n"


def _fmt(seconds: float) -> str:
    if seconds < 1e-3:
        return f"{seconds * 1e6:.0f} us"
    if seconds < 1:
        return f"{seconds * 1e3:.1f} ms"
    return f"{seconds:.2f} s"


def compare(result: engine.RegexResult, timeout: float = 5.0, rows: int = 6) -> tuple[str, list[dict]]:
    """Race the backtracking engine against the linear matcher on one attack string."""
    c = result.confirmation
    if c is None or not c.confirmed or c.attack is None:
        return "nothing to compare: no confirmed attack string for this pattern\n", []
    attack = c.attack
    pattern = result.pattern.encode("latin-1") if result.is_bytes else result.pattern
    try:
        linear = pike.compile(pattern, result.flags)
    except (nfa.UnsupportedRegex, nfa.TooLarge, rp.RegexSyntaxError) as exc:
        return f"the linear matcher cannot run this pattern: {exc}\n", []
    top = max(p[0] for p in c.points) if c.points else 8
    if c.timed_out and c.attack is not None and c.points:
        top = max(top, c.points[-1][0] + 1)
    if c.status == "exponential":
        counts = sorted({max(1, top - 2 * k) for k in range(rows - 2)} | {top + 2, top + 4})
    else:
        counts = sorted({max(1, int(top / (2**k))) for k in range(rows - 1)} | {top * 2})
    table = []
    out = [f"pattern: {show_pattern(result)}   mode: {result.mode}", f"input:   {attack.describe()}", ""]
    out.append(
        f"{'n':>7} {'length':>8} {'re (backtracking)':>20} {'redoscan linear matcher':>26} {'NFA steps':>11}"
    )
    with Sandbox(step_timeout=timeout, job_timeout=timeout + 5) as sandbox:
        for n in counts:
            text = attack.build(n)
            job = {
                "pattern": result.pattern,
                "is_bytes": result.is_bytes,
                "flags": result.flags,
                "mode": result.mode,
                "prefix": attack.prefix,
                "pump": attack.pump,
                "suffix": attack.suffix,
                "counts": [n],
                "stop_after": 1e9,
            }
            m = sandbox.run(job)
            data = text.encode("latin-1") if result.is_bytes else text
            t0 = time.perf_counter()
            getattr(linear, result.mode)(data)
            mine = time.perf_counter() - t0
            if m.points:
                theirs: float | None = m.points[0][2]
                shown = _fmt(theirs)
            elif m.timed_out:
                theirs = None
                shown = f"> {timeout:g} s (killed)"
            else:
                theirs = None
                shown = "error"
            table.append(
                {
                    "n": n,
                    "length": len(text),
                    "re_seconds": theirs,
                    "linear_seconds": mine,
                    "steps": linear.steps,
                }
            )
            out.append(f"{n:>7} {len(text):>8} {shown:>20} {_fmt(mine):>26} {linear.steps:>11}")
    return "\n".join(out) + "\n", table
