"""Dynamic confirmation: time the real engine and fit the growth curve.

The static analysis says "this *might* be slow". This module settles it. For
one attack ``prefix + pump * n + suffix`` it measures ``re`` (in the sandbox
child process) for growing ``n`` and looks at how the time grows:

* On a log-log plot a polynomial ``t = c * L**d`` is a straight line with
  slope ``d``. So the slope of the last few points is the *measured degree*:
  about 1 for a healthy regex, 2 for quadratic, 3 for cubic.
* An exponential has no fixed slope; it gets steeper for ever. Where we can
  measure it (a few dozen characters) the slope is already far above any
  realistic polynomial, so a slope of ``EXPONENTIAL_SLOPE`` or more is reported
  as exponential.

A run that had to be killed counts as a data point too: "at least this many
seconds for this input".
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from redoscan.attack import Attack
from redoscan.sandbox import Measurement, Sandbox

EXPONENTIAL_SLOPE = 6.0
POLYNOMIAL_SLOPE = 1.5
MIN_EVIDENCE_SECONDS = 0.02  # a "slow" verdict needs at least one measurement this long
NOISE_FLOOR_SECONDS = 0.0002
MIN_R2 = 0.85
DENSE_STEPS = 32
GROWTH = 1.25


@dataclass(slots=True)
class Settings:
    max_length: int = 30_000  # longest attack string that is tried
    step_timeout: float = 3.0  # seconds one match may take before the child is killed
    stop_after: float = 0.25  # stop growing the input once one match takes this long
    max_attacks: int = 6  # attack strings tried per regex


@dataclass(slots=True)
class Confirmation:
    status: str  # "exponential", "polynomial" or "unconfirmed"
    reason: str
    attack: Attack | None = None
    degree: float | None = None  # measured slope on the log-log plot
    factor: float | None = None  # exponential only: time multiplies by this per extra pump
    r2: float | None = None
    slowest: tuple[int, float] | None = None  # (input length, seconds) of the slowest measurement
    timed_out: bool = False
    points: list[tuple[int, int, float, bool]] = field(default_factory=list)
    noisy: bool = False  # borderline or scattered measurements: worth measuring once more

    @property
    def confirmed(self) -> bool:
        return self.status in ("exponential", "polynomial")


def schedule(pump_len: int, fixed_len: int, max_length: int) -> list[int]:
    """Pump counts to try: 1, 2, ... 32, then growing by 25% up to the length cap."""
    room = max(1, (max_length - fixed_len) // max(1, pump_len))
    counts = []
    n = 1
    while n <= room:
        counts.append(n)
        n = n + 1 if n < DENSE_STEPS else max(n + 1, int(n * GROWTH))
    return counts


def _fit(xs: list[float], ys: list[float]) -> tuple[float, float]:
    """Least-squares line through the points; returns (slope, R squared)."""
    n = len(xs)
    mx = sum(xs) / n
    my = sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0:
        return 0.0, 0.0
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    slope = sxy / sxx
    syy = sum((y - my) ** 2 for y in ys)
    r2 = 1.0 if syy == 0 else (sxy * sxy) / (sxx * syy)
    return slope, r2


def classify(m: Measurement) -> Confirmation:
    """Decide what a series of timings shows."""
    if m.error and not m.points:
        return Confirmation("unconfirmed", m.error)
    series = [(n, length, t) for n, length, t, _ in m.points]
    timed_out = m.timed_out is not None
    if timed_out:
        series.append((m.timed_out[0], m.timed_out[1], max(m.timeout_seconds, NOISE_FLOOR_SECONDS)))
    if not series:
        return Confirmation("unconfirmed", "no measurements")
    _slowest_n, slowest_len, slowest_t = max(series, key=lambda p: p[2])
    out = Confirmation(
        "unconfirmed", "", slowest=(slowest_len, slowest_t), timed_out=timed_out, points=list(m.points)
    )
    if slowest_t < MIN_EVIDENCE_SECONDS:
        out.reason = f"fast: at most {slowest_t * 1000:.2f} ms for {slowest_len} characters"
        return out
    # A match never gets faster when the input grows, so a point that is slower than a
    # later one is a noise spike (another process took the core). Flatten those.
    smooth = []
    floor = float("inf")
    for n, length, t in reversed(series):
        floor = min(floor, t)
        smooth.append((n, length, floor))
    smooth.reverse()
    usable = [p for p in smooth if p[2] >= NOISE_FLOOR_SECONDS]
    # Fit the part of the curve within a factor of 100 of the slowest point (at least 5
    # points): the fast early points are dominated by fixed costs, not by the growth.
    top = usable[-1][2] if usable else 0.0
    tail = [p for p in usable if p[2] >= top / 100]
    if len(tail) < 5:
        tail = usable[-5:]
    if len(tail) < 2 or tail[-1][1] <= tail[0][1]:
        if timed_out and len(series) >= 2:
            # Went from "too fast to time" straight to the timeout in one small step.
            prev = series[-2]
            tail = [(prev[0], prev[1], max(prev[2], NOISE_FLOOR_SECONDS / 10)), series[-1]]
        else:
            out.reason = "not enough measurements above the timer noise"
            return out
    slope, r2 = _fit([math.log(p[1]) for p in tail], [math.log(p[2]) for p in tail])
    out.degree = round(slope, 2)
    out.r2 = round(r2, 3)
    if slope >= EXPONENTIAL_SLOPE:
        per_pump, _ = _fit([float(p[0]) for p in tail], [math.log(p[2]) for p in tail])
        out.status = "exponential"
        out.factor = round(math.exp(per_pump), 2)
        out.reason = f"time multiplies by about {out.factor:g} for every extra repetition of the pump"
    elif slope >= POLYNOMIAL_SLOPE and (r2 >= MIN_R2 or timed_out) and len(tail) >= 3:
        out.status = "polynomial"
        out.reason = f"time grows like length^{slope:.1f}"
    elif slope >= POLYNOMIAL_SLOPE:
        out.reason = f"measurements too noisy to be sure (exponent {slope:.2f}, R^2 {r2:.2f})"
        out.noisy = True
    else:
        out.reason = f"grows about linearly (measured exponent {slope:.2f})"
        out.noisy = slope >= 1.25
    return out


def confirm_attack(
    sandbox: Sandbox, pattern: str, is_bytes: bool, flags: int, mode: str, attack: Attack, s: Settings
):
    """Measure one attack string and classify the growth."""
    counts = schedule(len(attack.pump), len(attack.prefix) + len(attack.suffix), s.max_length)
    job = {
        "pattern": pattern,
        "is_bytes": is_bytes,
        "flags": flags,
        "mode": mode,
        "prefix": attack.prefix,
        "pump": attack.pump,
        "suffix": attack.suffix,
        "counts": counts,
        "stop_after": s.stop_after,
    }
    sandbox.step_timeout = s.step_timeout
    result = classify(sandbox.run(job))
    if result.noisy:
        # One more try; keep the cleaner of the two runs.
        again = classify(sandbox.run(job))
        if again.confirmed or (again.r2 or 0) > (result.r2 or 0):
            result = again
    result.attack = attack
    return result


def _rank(c: Confirmation) -> tuple:
    order = {"exponential": 2, "polynomial": 1, "unconfirmed": 0}[c.status]
    return order, c.degree or 0.0, (c.slowest or (0, 0.0))[1]


def confirm(
    sandbox: Sandbox, pattern: str, is_bytes: bool, flags: int, mode: str, attacks: list[Attack], s: Settings
):
    """Try the attack strings in order and return the worst behaviour that was measured."""
    best: Confirmation | None = None
    for attack in attacks[: s.max_attacks]:
        if best is not None and best.status == "polynomial":
            # Keep going only if this candidate could show something worse.
            stronger = attack.witness.kind == "exponential" or (
                best.attack is not None and best.attack.witness.via_search and not attack.witness.via_search
            )
            if not stronger:
                break
        result = confirm_attack(sandbox, pattern, is_bytes, flags, mode, attack, s)
        if best is None or _rank(result) > _rank(best):
            best = result
        if best.status == "exponential":
            break
    return best if best is not None else Confirmation("unconfirmed", "no attack string could be built")
