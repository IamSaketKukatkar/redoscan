import pytest

from redoscan import ambiguity, nfa
from redoscan import parser as rp


def kinds(pattern, search=False, flags=0):
    result = ambiguity.analyse(rp.parse(pattern, flags), search=search)
    return [(w.kind, w.via_search) for w in result.witnesses], result


EXPONENTIAL = [
    r"(a+)+$",
    r"(a*)*b",
    r"(a|a)*b",
    r"(a|aa)+$",
    r"(a|a?)+$",
    r"([a-zA-Z]+)*$",
    r"^(([a-z])+.)+[A-Z]([a-z])+$",
    r"(\w+\s?)+$",
    r"(x+x+)+y",
    r"(?:\d+\.?)+$",
    r"(a+|b+)*c",
]
POLYNOMIAL = [
    r"\d+\d+$",
    r"\s*#?\s*$",
    r".*.*=.*",
    r"a*a*a*b",
    r"(.*a){20}",
    r"\w+\d+x",
]
SAFE = [
    r"^\d+$",
    r"abc",
    r"^(a|b)+c$",
    r"^[a-z]+@[0-9]+\.com$",
    r"(ab)+c",
    r"^a+b+c+$",
    r"(a|b|c)*d",
    r"^\w+\s\d+$",
    r"a{3}b{2,4}",
    r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
]


@pytest.mark.parametrize("pattern", EXPONENTIAL)
def test_exponential_ambiguity_is_found(pattern):
    found, _ = kinds(pattern)
    assert ("exponential", False) in found


@pytest.mark.parametrize("pattern", POLYNOMIAL)
def test_polynomial_ambiguity_is_found(pattern):
    found, result = kinds(pattern)
    assert ("polynomial", False) in found
    assert ("exponential", False) not in found
    assert result.degree_hint >= 2


@pytest.mark.parametrize("pattern", SAFE)
def test_unambiguous_patterns_have_no_witness_when_anchored(pattern):
    found, result = kinds(pattern)
    assert found == []
    assert result.degree_hint == 1


def test_search_restart_overlap_is_reported_separately():
    assert kinds(r"\s+$")[0] == []
    found, _ = kinds(r"\s+$", search=True)
    assert found == [("polynomial", True)]
    # Anchored at the start: the search cannot restart, so there is nothing to report.
    assert kinds(r"^\s+$", search=True)[0] == []
    # With MULTILINE "^" can match after any newline, so the overlap is back.
    assert ("polynomial", True) in kinds(r"^\s+$", search=True, flags=rp.FLAG_M)[0]


def test_pump_is_readable_by_both_paths():
    _, result = kinds(r"^(a|aa)+$")
    w = result.witnesses[0]
    assert set(w.pump) == {"a"} and len(w.paths) == 2
    assert w.paths[0] != w.paths[1]
    assert len(w.paths[0]) == len(w.paths[1]) == len(w.pump) == len(w.pump_sets)


def test_nested_star_is_ambiguous_through_two_epsilon_routes():
    _, result = kinds(r"(a*)*b")
    w = result.witnesses[0]
    assert w.kind == "exponential" and w.pump == "a"
    assert w.paths[0] == w.paths[1]  # same positions, different loops in between


def test_prefix_leads_to_the_loop():
    _, result = kinds(r"id=(\d+)+;")
    w = result.witnesses[0]
    assert w.prefix.startswith("id=") and w.pump.isdigit()


def test_word_boundary_prunes_impossible_paths():
    # Between two word characters \b can never hold, so the two loops cannot be adjacent.
    assert kinds(r"\w+\b\w+$")[0] == []
    assert kinds(r"\w+\B\w+$")[0] != []


def test_disjoint_classes_do_not_overlap():
    assert kinds(r"[a-m]+[n-z]+$")[0] == []
    assert kinds(r"[a-m]+[m-z]+$")[0] != []


def test_approximations_are_reported_as_notes():
    _, result = kinds(r"(a+)\1+$")
    assert any("backreference" in note for note in result.notes)
    _, result = kinds(r"x(?=(a+)+b)")
    assert any("lookahead" in note for note in result.notes)
    assert result.witnesses and result.witnesses[0].kind == "exponential"
    _, result = kinds(r"(?>a+)+b")
    assert any("atomic" in note for note in result.notes)
    _, result = kinds(r"(a{1,100}){1,100}$")
    assert any("bounded repeat" in note for note in result.notes)
    _, result = kinds(r"(ab|a.){200}c")
    assert any("repeat count 200" in note for note in result.notes)
    assert result.witnesses and result.witnesses[0].kind == "exponential"


def test_budget_is_respected_and_reported():
    parsed = rp.parse("(" + "|".join(f"a{{{i}}}" for i in range(1, 30)) + ")*$")
    result = ambiguity.analyse(parsed, budget=50)
    assert result.budget_exceeded
    assert any("budget" in note for note in result.notes)


def test_too_large_patterns_raise_a_clear_error():
    with pytest.raises(nfa.TooLarge):
        ambiguity.analyse(rp.parse("(?:" + "[a-z]{40}" * 200 + ")x*"))


def test_long_alternation_does_not_hit_the_recursion_limit():
    words = "|".join(f"w{i}" for i in range(800))
    result = ambiguity.analyse(rp.parse(f"(?:{words})+$"))
    assert result.positions > 2000
    assert all(w.kind != "exponential" for w in result.witnesses)


def test_empty_and_trivial_patterns():
    for pattern in ("", "a", "()", "a?", "(?:)*"):
        assert kinds(pattern)[0] == []
