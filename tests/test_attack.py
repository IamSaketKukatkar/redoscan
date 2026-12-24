import re

from redoscan import ambiguity, attack
from redoscan import parser as rp


def build(pattern, mode="match", flags=0):
    parsed = rp.parse(pattern, flags)
    analysis = ambiguity.analyse(parsed, search=(mode == "search"))
    return attack.candidates(parsed, analysis, mode), analysis


def test_first_candidate_does_not_match():
    for pattern in (r"^(a+)+$", r"(\d+\.?)+x", r"^(\w+\s?)*$", r"'(''|\\\\|[^'])*'"):
        found, _ = build(pattern)
        assert found, pattern
        first = found[0]
        assert first.oracle_matches is False
        assert re.match(pattern, first.build(4)) is None, pattern


def test_suffix_comes_from_what_the_loop_cannot_read():
    found, _ = build(r"^[^/#]*@[^/#]*@x")
    assert found[0].suffix in ("/", "#")


def test_search_mode_adds_a_prefix_when_the_plain_attack_would_match():
    found, _ = build(r"^ +| +$", mode="search")
    first = found[0]
    assert first.prefix != "" and first.oracle_matches is False
    assert re.search(r"^ +| +$", first.build(5)) is None


def test_pump_variant_reuses_characters():
    _, analysis = build(r"<[^>]+?>|x", mode="search")
    variants = [p for w in analysis.witnesses for p in attack.pumps(w)]
    assert "<<" in variants


def test_no_witness_means_no_candidates():
    assert build(r"^\d+$")[0] == []


def test_candidates_are_limited_and_distinct():
    found, _ = build(r"(a+)+(b+)+(c+)+(d+)+(e+)+(f+)+(g+)+$")
    assert 0 < len(found) <= attack.MAX_CANDIDATES
    assert len({(a.prefix, a.pump, a.suffix) for a in found}) == len(found)


def test_oracle_is_skipped_for_backreferences():
    found, _ = build(r"(a+)\1+$")
    assert found and all(a.oracle_matches is None for a in found)


def test_bytes_candidates_stay_in_one_byte():
    found, _ = build(rb"^([\x80-\xff]+)+$")
    assert found and all(ord(ch) < 256 for a in found for ch in a.build(2))
