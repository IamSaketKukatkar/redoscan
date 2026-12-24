"""End-to-end: static analysis plus timing of the real engine."""

import re

import pytest

from redoscan import engine


def test_exponential_regex_is_confirmed_with_a_working_attack(sandbox, quick):
    result = engine.check(r"^(a+)+$", 0, "match", settings=quick, sandbox=sandbox)
    assert result.status == "exponential" and result.rule == "RDS001" and result.level == "error"
    attack = result.confirmation.attack
    # The attack string really does not match, which is what forces the backtracking.
    assert re.match(r"^(a+)+$", attack.build(3)) is None
    assert result.confirmation.factor > 1.5
    assert result.confirmation.slowest[0] < 200


def test_polynomial_regex_is_confirmed_with_a_measured_degree(sandbox, quick):
    result = engine.check(r"\d+\d+$", 0, "match", settings=quick, sandbox=sandbox)
    assert result.status == "polynomial" and result.rule == "RDS002" and result.level == "error"
    assert 1.5 <= result.confirmation.degree < 4


def test_quadratic_search_is_confirmed(sandbox, quick):
    result = engine.check(r"\s+$", 0, "search", settings=quick, sandbox=sandbox)
    assert result.status == "polynomial" and result.rule in ("RDS003", "RDS002")
    # The same pattern cannot be attacked when it is anchored with match().
    assert engine.check(r"\s+$", 0, "match", settings=quick, sandbox=sandbox).status == "safe"


class FakeSandbox:
    """Returns made-up timings that follow an exact curve, so rule mapping can be tested without noise."""

    step_timeout = 3.0

    def __init__(self, curve):
        self.curve = curve

    def run(self, job):
        from redoscan.sandbox import Measurement

        m = Measurement()
        fixed = len(job["prefix"]) + len(job["suffix"])
        for n in job["counts"]:
            length = fixed + n * len(job["pump"])
            t = self.curve(length)
            m.points.append((n, length, t, False))
            if t > job["stop_after"]:
                break
        return m


def test_rule_and_level_follow_the_measured_growth():
    quadratic = FakeSandbox(lambda n: 4e-9 * n * n)
    cubic = FakeSandbox(lambda n: 1e-9 * n**3)
    flat = FakeSandbox(lambda n: 1e-8 * n)
    settings = engine.confirm.Settings()
    r = engine.finish(engine.static_check(r"\s+$", 0, "search"), quadratic, settings)
    assert (r.status, r.rule, r.level) == ("polynomial", "RDS003", "warning")
    assert "quadratic rescan" in r.message and "measured degree 2.0" in r.message
    r = engine.finish(engine.static_check(r"\d+\d+$", 0, "match"), quadratic, settings)
    assert (r.status, r.rule, r.level) == ("polynomial", "RDS002", "error")
    r = engine.finish(engine.static_check(r"\s+$", 0, "search"), cubic, settings)
    assert (r.rule, r.level) == ("RDS002", "error")  # worse than quadratic is never just a warning
    r = engine.finish(engine.static_check(r"(a+)+$", 0, "match"), flat, settings)
    assert (r.status, r.rule, r.level) == ("unconfirmed", "RDS001", "note")
    safe = engine.static_check(r"^abc$")
    assert engine.finish(safe, flat, settings) is safe and safe.status == "safe"


def test_ambiguous_but_harmless_regex_is_not_confirmed(sandbox, quick):
    # (a+)+ alone always matches something, so the engine never has to backtrack.
    result = engine.check(r"(a+)+", 0, "match", settings=quick, sandbox=sandbox)
    assert result.status == "unconfirmed" and result.level == "note" and not result.confirmed
    assert result.flagged


def test_possessive_quantifier_is_flagged_statically_but_measured_safe(sandbox, quick):
    result = engine.check(r"(a++)+b", 0, "match", settings=quick, sandbox=sandbox)
    assert result.status == "unconfirmed"
    assert any("possessive" in note for note in result.notes)


def test_bytes_pattern_end_to_end(sandbox, quick):
    result = engine.check(rb"^(\w+\s?)*$", 0, "match", settings=quick, sandbox=sandbox)
    assert result.status == "exponential" and result.is_bytes


@pytest.mark.parametrize("pattern", [r"^\d+$", r"abc", r"^[a-z]+@[a-z]+\.com$", r"a{2,5}", ""])
def test_safe_patterns_need_no_measurement(pattern):
    result = engine.check(pattern, 0, "match", dynamic=True, sandbox=None)
    assert result.status == "safe" and result.rule is None and not result.flagged


def test_invalid_and_oversized_patterns_are_skipped_with_a_reason():
    result = engine.static_check("(unclosed")
    assert result.status == "skipped" and "not a valid Python regular expression" in result.message
    result = engine.static_check("(?:" + "[a-z]{40}" * 200 + ")x*")
    assert result.status == "skipped" and "too large" in result.message


def test_static_only_mode_never_confirms():
    result = engine.check(r"(a+)+$", dynamic=False)
    assert result.status == "unconfirmed" and "not measured" in result.message
    assert result.rule == "RDS001" and result.attacks


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        engine.static_check("a", 0, "findall")


def test_flags_change_the_verdict():
    # Without VERBOSE the spaces are literal and separate the two loops.
    assert engine.static_check(r"\d+ \d+$", 0, "match").status == "safe"
    assert engine.static_check(r"\d+ \d+$", 64, "match").flagged
