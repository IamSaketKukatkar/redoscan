from redoscan import charset as cs


def test_normalize_merges_touching_and_overlapping_ranges():
    assert cs.normalize([(5, 9), (1, 3), (4, 4), (8, 12)]) == ((1, 12),)
    assert cs.normalize([]) == ()


def test_negate_round_trip_and_edges():
    digits = ((48, 57),)
    assert cs.negate(cs.negate(digits)) == digits
    assert cs.negate(()) == cs.ANY
    assert cs.negate(cs.ANY) == ()
    assert cs.negate(((0, 10),), 255) == ((11, 255),)


def test_intersect_and_union():
    lower = ((97, 122),)
    assert cs.intersect(lower, ((100, 200),)) == ((100, 122),)
    assert cs.intersect(lower, ((48, 57),)) == ()
    assert cs.union(lower, ((123, 130),)) == ((97, 130),)


def test_contains_uses_inclusive_bounds():
    s = ((10, 10), (97, 99))
    assert cs.contains(s, 10) and cs.contains(s, 97) and cs.contains(s, 99)
    assert not cs.contains(s, 11) and not cs.contains(s, 96) and not cs.contains(s, 100)


def test_pick_prefers_readable_characters_and_skips_surrogates():
    assert cs.pick(cs.ANY) == "a"
    assert cs.pick(((48, 57),)) == "0"
    assert cs.pick(((0xD800, 0xE000),)) == "\ue000"
    assert cs.pick(((0x1F600, 0x1F600),)) == "\U0001f600"


def test_unicode_categories_match_python_re():
    import re

    for ch in "a9_ \t\u00e9\u0663\u3000\u200c\U0001f600":
        assert cs.contains(cs.unicode_word(), ord(ch)) == bool(re.fullmatch(r"\w", ch)), ch
        assert cs.contains(cs.unicode_digit(), ord(ch)) == bool(re.fullmatch(r"\d", ch)), ch
        assert cs.contains(cs.unicode_space(), ord(ch)) == bool(re.fullmatch(r"\s", ch)), ch


def test_case_closure_small_and_huge_sets():
    closed, exact = cs.case_closure(cs.from_chars("aZ\u00e9"))
    assert exact
    assert all(cs.contains(closed, ord(c)) for c in "aAzZ\u00e9\u00c9")
    closed, exact = cs.case_closure(((0, 0x10FFFF),))
    assert closed == cs.ANY
    big = cs.negate(cs.from_chars("A"))
    closed, exact = cs.case_closure(big)
    assert not exact and cs.contains(closed, ord("A"))


def test_describe_is_ascii_safe():
    text = cs.describe(((0, 9), (0x1F600, 0x1F600), (97, 122)))
    assert text.isascii() and "a-z" in text
    assert cs.describe(cs.ANY) == "any character"
