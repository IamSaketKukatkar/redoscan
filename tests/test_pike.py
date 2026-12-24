"""The linear matcher is checked against the real ``re`` module (differential testing)."""

import itertools
import random
import re
import time

import pytest

from redoscan import nfa, pike

CASES = [
    (r"(\w+)@(\w+)\.com", "mail bob@example.com now"),
    (r"a*?b|ab", "aab"),
    (r"(?<=x)a(?!b)", "xab xac"),
    (r"\bfoo\b", "a foo b"),
    (r"(a)?(?(1)b|c)", "c"),
    (r"(a)?(?(1)b|c)", "ab"),
    (r"^$", ""),
    (r"^a$", "a\n"),
    (r"(?m)^b$", "a\nb\nc"),
    (r"x*", "aaa"),
    (r"(a|ab)(c|bcd)(d*)", "abcd"),
    (r"(?i)straSSe", "STRASSE"),
    (r"[^\W\d_]+", "abc123"),
    (r"\d{2,4}?-", "12345-"),
    (r"(?s).+", "a\nb"),
    (r"(?:a|b)+?c", "ababc"),
    (r"\Aab\Z", "ab"),
    (r"a\Bb", "ab a b"),
    (r"(a+)(b+)?", "aaab"),
    (r"[\U0001f600-\U0001f64f]+", "hi \U0001f600\U0001f601!"),
]


@pytest.mark.parametrize(("pattern", "text"), CASES)
def test_same_match_and_groups_as_re(pattern, text):
    mine = pike.compile(pattern)
    theirs = re.compile(pattern)
    for name in ("search", "match", "fullmatch"):
        a = getattr(mine, name)(text)
        b = getattr(theirs, name)(text)
        assert (a is None) == (b is None), name
        if a is not None:
            assert a.span() == b.span(), name
            expected = tuple(None if s == (-1, -1) else s for s in b.regs[1:])
            assert a.groups == expected, name


_ATOMS = [
    "a",
    "b",
    "c",
    ".",
    "[ab]",
    "[^a]",
    r"\d",
    r"\w",
    r"\s",
    "x",
    " ",
    "1",
    r"\b",
    "^",
    "$",
    "(?=a)",
    "(?!b)",
    "(?<=a)",
]
_CONSUMING = ["a", "b", "c", ".", "[ab]", "[^a]", r"\d", r"\w", r"\s", "x", " ", "1"]


def _random_pattern(rng, depth=0, must_consume=False):
    """A random pattern. Loop bodies always consume a character: for bodies that can match
    the empty string, backtracking engines and automata engines legitimately differ."""
    roll = rng.random()
    if depth > 3 or roll < 0.35:
        return rng.choice(_CONSUMING if must_consume else _ATOMS)
    if roll < 0.55:
        return _random_pattern(rng, depth + 1, must_consume) + _random_pattern(rng, depth + 1, False)
    if roll < 0.70:
        left = _random_pattern(rng, depth + 1, must_consume)
        return "(?:" + left + "|" + _random_pattern(rng, depth + 1, must_consume) + ")"
    if roll < 0.85 and not must_consume:
        body = _random_pattern(rng, depth + 1, True)
        return "(" + body + ")" + rng.choice(["*", "+", "?", "*?", "+?", "??", "{1,2}", "{2}", "{0,2}?"])
    return "(" + _random_pattern(rng, depth + 1, must_consume) + ")"


def test_differential_against_re_on_random_patterns():
    rng = random.Random(20261224)
    checks = 0
    for _ in range(1500):
        pattern = _random_pattern(rng)
        theirs = re.compile(pattern)
        mine = pike.compile(pattern)
        for _ in range(4):
            text = "".join(rng.choice("abc1 x\n") for _ in range(rng.randint(0, 8)))
            for name in ("search", "match", "fullmatch"):
                a = getattr(mine, name)(text)
                b = getattr(theirs, name)(text)
                assert (a and a.span()) == (b and b.span()), (pattern, text, name)
                checks += 1
    assert checks == 18000


def test_work_grows_linearly_on_an_input_that_kills_backtracking():
    regex = pike.compile(r"(a+)+$")
    steps = []
    for n in (100, 200, 400, 800):
        assert regex.match("a" * n + "!") is None
        steps.append(regex.steps)
    # Doubling the input must double the work, give or take the constant part.
    for small, big in itertools.pairwise(steps):
        assert 1.8 < big / small < 2.2
    assert steps[-1] <= 12 * 801 * len(regex.program)


def test_thirty_characters_that_take_re_minutes_take_milliseconds_here():
    regex = pike.compile(r"^(a|aa)+$")
    started = time.perf_counter()
    assert regex.search("a" * 60 + "b") is None
    assert time.perf_counter() - started < 2.0  # generous: this is microseconds of work


def test_empty_input_and_empty_pattern():
    assert pike.compile("").search("").span() == (0, 0)
    assert pike.compile("a*").fullmatch("").span() == (0, 0)
    assert pike.compile("a").search("") is None


def test_bytes_patterns():
    regex = pike.compile(rb"\w+\xff")
    assert regex.search(b"ab\xff").span() == (0, 3)
    with pytest.raises(TypeError):
        regex.search("text")
    with pytest.raises(TypeError):
        pike.compile("a").search(b"a")


@pytest.mark.parametrize("pattern", [r"(a)\1", r"(?>a+)b", r"a++b", r"(?<=a+)b"])
def test_constructs_that_need_backtracking_are_refused(pattern):
    with pytest.raises((nfa.UnsupportedRegex, re.error, ValueError)):
        pike.compile(pattern)


def test_expansion_cap():
    with pytest.raises(nfa.TooLarge):
        pike.compile("(?:a{1000}){1000}")
