"""Differential test of the linear matcher against Python's ``re``.

Usage:  python benchmarks/differential.py [--patterns N] [--seed S]

Generates random patterns and random short texts, runs ``search``, ``match``
and ``fullmatch`` in both engines and compares the match spans. Patterns
where a loop body can match the empty string (such as ``(a?)*``) are counted
separately: there the two engine families legitimately disagree, because a
backtracking engine stops a loop at the first empty iteration while an
automaton explores all paths.
"""

from __future__ import annotations

import argparse
import os
import random
import re
import sys
import time
import warnings

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from redoscan import nfa, pike
from redoscan import parser as rp

ATOMS = [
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
    r"\B",
    "^",
    "$",
    "(?=a)",
    "(?!b)",
    "(?<=a)",
    "(?<!b)",
    r"\A",
    r"\Z",
    "[a-c1]",
    "\\.",
]
QUANTIFIERS = ["*", "+", "?", "*?", "+?", "??", "{1,2}", "{2}", "{0,2}?", "{2,}", "{,2}"]
ALPHABET = "abc1 x\n."


def random_pattern(rng: random.Random, depth: int = 0) -> str:
    roll = rng.random()
    if depth > 3 or roll < 0.35:
        return rng.choice(ATOMS)
    if roll < 0.55:
        return random_pattern(rng, depth + 1) + random_pattern(rng, depth + 1)
    if roll < 0.70:
        return "(?:" + random_pattern(rng, depth + 1) + "|" + random_pattern(rng, depth + 1) + ")"
    if roll < 0.85:
        return "(" + random_pattern(rng, depth + 1) + ")" + rng.choice(QUANTIFIERS)
    return "(" + random_pattern(rng, depth + 1) + ")"


def has_nullable_loop(node) -> bool:
    """True if some repetition (other than ``?``) has a body that can match the empty string."""
    if isinstance(node, rp.Repeat):
        if (node.hi is None or node.hi > 1) and nfa.width_range(node.item)[0] == 0:
            return True
        return has_nullable_loop(node.item)
    if isinstance(node, (rp.Cat, rp.Alt)):
        return any(has_nullable_loop(item) for item in node.items)
    if isinstance(node, (rp.Group, rp.Look, rp.Atomic)):
        return has_nullable_loop(node.item)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--patterns", type=int, default=20000)
    parser.add_argument("--seed", type=int, default=20261224)
    args = parser.parse_args(argv)
    rng = random.Random(args.seed)
    counts = {"plain": [0, 0, 0], "nullable_loop": [0, 0, 0]}  # patterns, checks, mismatches
    accept_disagreements = 0
    shown = 0
    started = time.perf_counter()
    for _ in range(args.patterns):
        pattern = random_pattern(rng)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                theirs = re.compile(pattern)
            except re.error:
                theirs = None
        try:
            mine = pike.compile(pattern)
        except (rp.RegexSyntaxError, nfa.UnsupportedRegex):
            mine = None
        if (theirs is None) != (mine is None):
            accept_disagreements += 1
            print(f"ACCEPT/REJECT DISAGREEMENT on {pattern!r}")
            continue
        if theirs is None:
            continue
        bucket = counts["nullable_loop" if has_nullable_loop(mine.parsed.tree) else "plain"]
        bucket[0] += 1
        for _ in range(4):
            text = "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 9)))
            for name in ("search", "match", "fullmatch"):
                a = getattr(mine, name)(text)
                b = getattr(theirs, name)(text)
                bucket[1] += 1
                if (a and a.span()) != (b and b.span()):
                    bucket[2] += 1
                    if bucket is counts["plain"] and shown < 10:
                        shown += 1
                        print(
                            f"MISMATCH {name} {pattern!r} on {text!r}: re={b and b.span()} linear={a and a.span()}"
                        )
    for name, (patterns, checks, bad) in counts.items():
        print(f"{name:14} patterns={patterns:6} checks={checks:7} mismatches={bad}")
    print(f"accept/reject disagreements: {accept_disagreements}")
    print(f"seed={args.seed} python={sys.version.split()[0]} seconds={time.perf_counter() - started:.1f}")
    return 1 if counts["plain"][2] or accept_disagreements else 0


if __name__ == "__main__":
    sys.exit(main())
