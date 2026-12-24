"""Sets of characters stored as sorted, non-overlapping code point ranges.

A regex atom such as ``[a-z0-9_]`` or ``\\w`` matches a *set* of characters.
Unicode has 1,114,112 code points, so a set is kept as a tuple of inclusive
``(low, high)`` ranges instead of one entry per character. Every operation
keeps the tuple sorted and merged, which makes two equal sets compare equal.
"""

from __future__ import annotations

from bisect import bisect_right
from functools import cache, lru_cache

MAX_CP = 0x10FFFF
Ranges = tuple[tuple[int, int], ...]

EMPTY: Ranges = ()
ANY: Ranges = ((0, MAX_CP),)
NEWLINE: Ranges = ((10, 10),)


def normalize(pairs) -> Ranges:
    """Sort ranges and merge the ones that touch or overlap."""
    return _normalize(tuple(pairs))


@lru_cache(maxsize=4096)
def _normalize(pairs: Ranges) -> Ranges:
    out: list[list[int]] = []
    for lo, hi in sorted(pairs):
        if out and lo <= out[-1][1] + 1:
            if hi > out[-1][1]:
                out[-1][1] = hi
        else:
            out.append([lo, hi])
    return tuple((lo, hi) for lo, hi in out)


def from_chars(chars: str) -> Ranges:
    return normalize((ord(c), ord(c)) for c in chars)


def union(a: Ranges, b: Ranges) -> Ranges:
    if not a:
        return b
    if not b:
        return a
    return normalize(a + b)


@lru_cache(maxsize=4096)
def negate(a: Ranges, max_cp: int = MAX_CP) -> Ranges:
    out = []
    nxt = 0
    for lo, hi in a:
        if lo > nxt:
            out.append((nxt, lo - 1))
        nxt = hi + 1
    if nxt <= max_cp:
        out.append((nxt, max_cp))
    return tuple(out)


@lru_cache(maxsize=65536)
def intersect(a: Ranges, b: Ranges) -> Ranges:
    out = []
    i = j = 0
    while i < len(a) and j < len(b):
        lo = max(a[i][0], b[j][0])
        hi = min(a[i][1], b[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


def clip(a: Ranges, max_cp: int) -> Ranges:
    return intersect(a, ((0, max_cp),))


def contains(a: Ranges, cp: int) -> bool:
    i = bisect_right(a, (cp, MAX_CP + 1)) - 1
    return i >= 0 and a[i][0] <= cp <= a[i][1]


def size(a: Ranges) -> int:
    return sum(hi - lo + 1 for lo, hi in a)


_PREFERRED = (
    "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ _-.,:;/=@!#%&'\"<>()[]{}+*?|~^$\\`\t\n\r"
)


@lru_cache(maxsize=65536)
def pick(a: Ranges) -> str:
    """Choose one readable character from a non-empty set (used in attack strings)."""
    if not a:
        raise ValueError("cannot pick a character from an empty set")
    for ch in _PREFERRED:
        if contains(a, ord(ch)):
            return ch
    for lo, hi in a:
        if 0xD800 <= lo <= 0xDFFF:  # lone surrogates cannot be encoded as UTF-8: step over them
            lo = 0xE000
        if lo <= hi:
            return chr(lo)
    return chr(a[0][0])


def _scan(pred) -> Ranges:
    out = []
    start = None
    for cp in range(MAX_CP + 1):
        if pred(chr(cp)):
            if start is None:
                start = cp
        elif start is not None:
            out.append((start, cp - 1))
            start = None
    if start is not None:
        out.append((start, MAX_CP))
    return tuple(out)


ASCII_DIGIT: Ranges = ((48, 57),)
ASCII_SPACE: Ranges = ((9, 13), (32, 32))
ASCII_WORD: Ranges = ((48, 57), (65, 90), (95, 95), (97, 122))


@cache
def unicode_digit() -> Ranges:
    return _scan(str.isdecimal)


@cache
def unicode_space() -> Ranges:
    return _scan(str.isspace)


@cache
def unicode_word() -> Ranges:
    return union(_scan(str.isalnum), ((95, 95),))


def category(letter: str, ascii_only: bool) -> Ranges:
    """The set for ``\\d``, ``\\s`` or ``\\w`` (lower-case letter), as Python's ``re`` defines it."""
    if letter == "d":
        return ASCII_DIGIT if ascii_only else unicode_digit()
    if letter == "s":
        return ASCII_SPACE if ascii_only else unicode_space()
    if letter == "w":
        return ASCII_WORD if ascii_only else unicode_word()
    raise ValueError(letter)


_CASE_EXACT_LIMIT = 4096


def case_closure(a: Ranges) -> tuple[Ranges, bool]:
    """Add the other-case form of every character (for the IGNORECASE flag).

    Returns ``(set, exact)``. Small sets are closed exactly with ``str.lower`` and
    ``str.upper``. For a huge set only its ASCII letters are closed and ``exact``
    is False; the rare special foldings of ``re`` (such as the Kelvin sign
    matching ``k``) are not modelled.
    """
    extra = []
    exact = True
    if size(a) <= _CASE_EXACT_LIMIT:
        for lo, hi in a:
            for cp in range(lo, hi + 1):
                ch = chr(cp)
                for other in (ch.lower(), ch.upper()):
                    if len(other) == 1 and other != ch:
                        extra.append((ord(other), ord(other)))
    else:
        exact = False
        for lo, hi in intersect(a, ((65, 90),)):
            extra.append((lo + 32, hi + 32))
        for lo, hi in intersect(a, ((97, 122),)):
            extra.append((lo - 32, hi - 32))
    if not extra:
        return a, exact
    return normalize(a + tuple(extra)), exact


def describe(a: Ranges, limit: int = 6) -> str:
    """A short human-readable form such as ``[a-z0-9]`` for messages."""
    if a == ANY:
        return "any character"
    parts = []
    for lo, hi in a[:limit]:
        parts.append(_show(lo) if lo == hi else f"{_show(lo)}-{_show(hi)}")
    more = ", ..." if len(a) > limit else ""
    return "[" + "".join(parts) + more + "]"


def _show(cp: int) -> str:
    ch = chr(cp)
    if ch.isascii() and ch.isprintable() and ch not in "[]-\\^":
        return ch
    if cp <= 0xFF:
        return f"\\x{cp:02x}"
    if cp <= 0xFFFF:
        return f"\\u{cp:04x}"
    return f"\\U{cp:08x}"
