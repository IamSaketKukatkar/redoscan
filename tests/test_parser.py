"""The parser is cross-checked against the real ``re.compile``."""

import re
import warnings

import pytest

from redoscan import charset as cs
from redoscan import parser as rp

VALID = [
    "",
    "abc",
    "a|b|",
    "(a)(?:b)(?P<n>c)(?P=n)\\1",
    "a*b+c?d{2}e{2,}f{,3}g{2,3}",
    "a*?b+?c??d{2,3}?",
    "a*+b++c?+d{1,2}+",
    "(?>abc)x",
    "[abc][^abc][a-z][]a][^]a][a\\-z][\\d\\s\\w][\\]]",
    "[a-]",
    "[-a]",
    "\\d\\D\\w\\W\\s\\S\\b\\B\\A\\Z",
    "^a$",
    ".",
    "(?=a)(?!b)(?<=c)(?<!d)",
    "(a)?(?(1)b|c)",
    "(?P<x>a)(?(x)b)",
    "(?i)abc",
    "(?i:a)b(?-i:c)",
    "(?s).",
    "(?x) a b # comment\n c",
    "(?#just a comment)a",
    "\\x41\\u0041\\U00000041\\101\\0\\07",
    "\\N{BULLET}",
    "\\.\\*\\+\\?\\(\\)\\[\\]\\{\\}\\|\\^\\$\\\\\\/\\-\\ ",
    "a{",
    "a{}",
    "a{,}",
    "a{1",
    "a{1,2",
    "a{x}",
    "{",
    "x{2}{",
    "a\\n\\t\\r\\f\\v\\a",
    "\u00e9+\U0001f600*",
    "(a|b)*c",
    "((((a))))",
    "[\\x00-\\x1f]",
    "(?:a|b|c|d){3,5}",
    "a{0}",
    "(?<=ab)c",
]
INVALID = [
    "(",
    ")",
    "a)",
    "(a",
    "*a",
    "+",
    "?",
    "a**",
    "a{2}{3}",
    "a+*",
    "[a",
    "[z-a]",
    "[\\d-z]",
    "\\",
    "\\q",
    "\\2",
    "(a)\\2",
    "(?P<n>a)(?P<n>b)",
    "(?P=nope)",
    "(?P<1a>x)",
    "(?z)",
    "(?",
    "(?<a)",
    "a{3,2}",
    "\\x4",
    "\\u12",
    "\\N{NOT A REAL NAME}",
    "(?i-i:a)",
    "(a)(?(2)b|c)",
    "(?(1)a|b|c)",
    "(\\1)",
    "[\\B]",
    "{1}",
    "^*",
    "(?#unclosed",
    "(?-:a",
    "(?a-a:x)",
]


def _re_accepts(pattern, flags=0):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            re.compile(pattern, flags)
        except (re.error, RecursionError, OverflowError):
            return False
    return True


@pytest.mark.parametrize("pattern", VALID)
def test_accepts_what_re_accepts(pattern):
    assert _re_accepts(pattern), "test data error: re rejects this"
    rp.parse(pattern)


@pytest.mark.parametrize("pattern", INVALID)
def test_rejects_what_re_rejects(pattern):
    assert not _re_accepts(pattern), "test data error: re accepts this"
    with pytest.raises(rp.RegexSyntaxError):
        rp.parse(pattern)


def test_group_numbering_and_names():
    parsed = rp.parse(r"(a)(?:b)(?P<third>c)((d))")
    assert parsed.groups == 4
    assert parsed.names == {"third": 2}


def test_quantifier_fields():
    node = rp.parse("a{2,5}?").tree
    assert isinstance(node, rp.Repeat)
    assert (node.lo, node.hi, node.greedy, node.possessive) == (2, 5, False, False)
    node = rp.parse("a*+").tree
    assert (node.lo, node.hi, node.greedy, node.possessive) == (0, None, True, True)
    assert rp.parse("a*+").has_atomic and rp.parse("a+").has_unbounded
    assert rp.parse("a{3,40}").max_bounded == 40


def test_literal_brace_is_not_a_quantifier():
    tree = rp.parse("a{x").tree
    assert isinstance(tree, rp.Cat) and len(tree.items) == 3


def test_flags_change_meaning():
    dot = rp.parse(".").tree
    assert not cs.contains(dot.set, 10)
    assert cs.contains(rp.parse(".", rp.FLAG_S).tree.set, 10)
    assert rp.parse("^", rp.FLAG_M).tree.kind == "bol_m"
    assert rp.parse("$").tree.kind == "eol"
    insensitive = rp.parse("k", rp.FLAG_I).tree
    assert cs.contains(insensitive.set, ord("K")) and cs.contains(insensitive.set, ord("k"))
    assert not cs.contains(rp.parse(r"\d", rp.FLAG_A).tree.set, 0x0663)
    assert cs.contains(rp.parse(r"\d").tree.set, 0x0663)


def test_scoped_flags_do_not_leak():
    tree = rp.parse("(?i:a)b").tree
    inner, outer = tree.items[0].item, tree.items[1]
    assert cs.contains(inner.set, ord("A"))
    assert not cs.contains(outer.set, ord("B"))


def test_verbose_mode_skips_whitespace_and_comments_but_not_in_classes():
    parsed = rp.parse("a b  # note\n [ #] \\  c", rp.FLAG_X)
    sets = [item.set for item in parsed.tree.items]
    assert len(sets) == 5
    assert cs.contains(sets[2], ord(" ")) and cs.contains(sets[2], ord("#"))
    assert sets[3] == ((32, 32),)


def test_negated_class_and_ranges():
    node = rp.parse("[^a-c\\d]").tree
    assert not cs.contains(node.set, ord("b")) and not cs.contains(node.set, ord("5"))
    assert cs.contains(node.set, ord("d")) and cs.contains(node.set, 0x1F600)


def test_bytes_patterns_are_limited_to_one_byte():
    parsed = rp.parse(rb"[^a]\w+")
    assert parsed.is_bytes
    assert parsed.tree.items[0].set[-1][1] == 255
    with pytest.raises(rp.RegexSyntaxError):
        rp.parse(b"\\u0041")
    with pytest.raises(TypeError):
        rp.parse(123)


def test_octal_versus_backreference():
    tree = rp.parse(r"(a)\1\101\0").tree
    assert isinstance(tree.items[1], rp.Backref)
    assert tree.items[2].set == ((65, 65),)
    assert tree.items[3].set == ((0, 0),)


def test_error_carries_a_position_and_plain_message():
    with pytest.raises(rp.RegexSyntaxError) as info:
        rp.parse("ab(cd")
    assert info.value.pos == 2
    assert "missing )" in str(info.value) and "position 2" in str(info.value)


def test_huge_and_deeply_nested_patterns_fail_cleanly():
    with pytest.raises(rp.RegexSyntaxError):
        rp.parse("a" * (rp.MAX_PATTERN_LENGTH + 1))
    with pytest.raises(rp.RegexSyntaxError):
        rp.parse("(" * 5000 + ")" * 5000)


def test_incompatible_flags_are_rejected_like_re():
    with pytest.raises(rp.RegexSyntaxError):
        rp.parse("a", rp.FLAG_A | rp.FLAG_U)
    with pytest.raises(rp.RegexSyntaxError):
        rp.parse(b"a", rp.FLAG_U)
    with pytest.raises(rp.RegexSyntaxError):
        rp.parse("a", rp.FLAG_L)
