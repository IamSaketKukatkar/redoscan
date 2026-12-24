"""Turn an ambiguity witness into concrete attack strings.

An attack string has three parts (the shape used by Wuestholz et al., 2017):

    prefix + pump * n + suffix

* ``prefix`` brings the matcher to the ambiguous loop,
* ``pump`` is the text that can be read in several ways; repeating it
  multiplies the number of ways,
* ``suffix`` makes the overall match *fail*, so the engine has to go back and
  try every one of those ways before it can give up.

The static analysis gives the prefix and the pump. The suffix is harder to
get right in general, so several candidates are produced and ranked: the
linear-time matcher is used as an oracle to put the candidates that really do
not match first. The dynamic check then decides which candidate, if any, is
slow.
"""

from __future__ import annotations

from dataclasses import dataclass

from redoscan import charset as cs
from redoscan import nfa, pike
from redoscan import parser as rp
from redoscan.ambiguity import Analysis, Witness

MAX_CANDIDATES = 6
_SUFFIXES = ("!", "\n!", "\x00", "", "~", "a!")


@dataclass(slots=True)
class Attack:
    prefix: str
    pump: str
    suffix: str
    witness: Witness
    oracle_matches: bool | None = None  # did the linear matcher accept a short version?

    def build(self, pumps: int) -> str:
        return self.prefix + self.pump * pumps + self.suffix

    def describe(self) -> str:
        return f"{self.prefix!r} + {self.pump!r} * n + {self.suffix!r}"


def _outside_char(analysis: Analysis, max_cp: int) -> str | None:
    """A character that no state of the NFA can read (so it always forces a failure)."""
    seen: cs.Ranges = ()
    for inst in analysis.program.insts:
        if inst.op == nfa.CHAR and inst.span != (-1, -1):
            seen = cs.union(seen, inst.set)
    rest = cs.negate(seen, max_cp)
    return cs.pick(rest) if rest else None


def candidates(parsed: rp.Parsed, analysis: Analysis, mode: str, limit: int = MAX_CANDIDATES) -> list[Attack]:
    """Attack strings to try, most promising first."""
    if not analysis.witnesses:
        return []
    max_cp = 255 if parsed.is_bytes else cs.MAX_CP
    outside = _outside_char(analysis, max_cp)
    base = ((outside,) if outside else ()) + _SUFFIXES
    try:
        oracle = pike.LinearRegex("", parsed=parsed)
    except (nfa.UnsupportedRegex, nfa.TooLarge, rp.RegexSyntaxError):
        oracle = None
    good: list[list[Attack]] = []
    doubtful: list[list[Attack]] = []
    seen: set[tuple[str, str, str]] = set()
    for witness in analysis.witnesses:
        mine_good: list[Attack] = []
        mine_doubtful: list[Attack] = []
        suffixes = list(dict.fromkeys((*base[:1], *_rejected_chars(analysis, witness, max_cp), *base[1:])))
        for pump in pumps(witness):
            shapes = [(witness.prefix, suffix) for suffix in suffixes]
            if mode == "search" and witness.prefix == "":
                # The text before the pump matters in a search: a pattern such as
                # "^ +| +$" matches at once when the spaces come first, and is slow
                # only when something else precedes them.
                shapes += [(suffix, suffix) for suffix in suffixes if suffix]
            found = 0
            for prefix, suffix in shapes:
                key = (prefix, pump, suffix)
                if key in seen:
                    continue
                seen.add(key)
                attack = Attack(prefix, pump, suffix, witness)
                if oracle is not None:
                    text = attack.build(4)
                    data = text.encode("latin-1") if parsed.is_bytes else text
                    attack.oracle_matches = getattr(oracle, mode)(data) is not None
                if attack.oracle_matches:
                    if len(mine_doubtful) < 2:
                        mine_doubtful.append(attack)
                else:
                    mine_good.append(attack)
                    found += 1
                    if found >= 2:
                        break
        good.append(mine_good)
        doubtful.append(mine_doubtful)
    # Exponential witnesses first. Then take turns between the witnesses, so that one
    # witness with many variants cannot crowd out the others. Candidates that the
    # oracle says still match come last: they are rarely slow.
    order = sorted(range(len(good)), key=lambda i: analysis.witnesses[i].kind != "exponential")
    out: list[Attack] = []
    for group in (good, doubtful):
        depth = 0
        while len(out) < limit and any(len(group[i]) > depth for i in order):
            for i in order:
                if len(group[i]) > depth and len(out) < limit:
                    out.append(group[i][depth])
            depth += 1
    return out


def _rejected_chars(analysis: Analysis, witness: Witness, max_cp: int) -> list[str]:
    """Characters that the loops of this witness cannot read: natural ways to end the pump with a failure."""
    out: list[str] = []
    insts = analysis.program.insts
    states = [witness.pivot] + ([witness.second] if witness.second is not None else [])
    for pc in states:
        rest = cs.negate(insts[pc].set, max_cp)
        for _ in range(3):
            if not rest:
                break
            ch = cs.pick(rest)
            if ch not in out:
                out.append(ch)
            rest = cs.intersect(rest, cs.negate(((ord(ch), ord(ch)),), max_cp))
    return out


def pumps(witness: Witness) -> list[str]:
    """Concrete pump strings for a witness.

    The analysis only fixes a *set* of characters for each pump position. The
    first string takes the most readable character of each set. The second
    reuses characters it has already used wherever the set allows it: a pump of
    one repeated character (``<<`` rather than ``<a``) gives the other branches
    of the pattern fewer chances to match early and end the search.
    """
    out = [witness.pump]
    if witness.pump_sets:
        used: list[str] = []
        chars = []
        for ranges in witness.pump_sets:
            choice = next((ch for ch in used if cs.contains(ranges, ord(ch))), None)
            if choice is None:
                choice = cs.pick(ranges)
                used.append(choice)
            chars.append(choice)
        reuse = "".join(chars)
        if reuse not in out:
            out.append(reuse)
    return out
