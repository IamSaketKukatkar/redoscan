"""A linear-time regex matcher: Thompson's NFA simulation in the form of Pike's VM.

A backtracking engine follows one path through the NFA at a time and goes
back when it fails, so it can walk the same states at the same input position
again and again. This matcher instead keeps the *set* of all states the NFA
could be in, and advances the whole set one character at a time. A state can
be in the set only once, so each character costs at most ``len(program)``
steps and the total is ``O(len(text) * len(program))`` no matter what the
pattern or the input looks like. This is the idea RE2, Go and Rust use.

Threads are kept in priority order, so the match it reports is the same
leftmost match a backtracking engine would report, including capture groups.

Not supported, on purpose: backreferences (matching them is NP-hard in
general), atomic groups and possessive quantifiers. Lookarounds are supported
by running a nested simulation, which costs extra time per check.
"""

from __future__ import annotations

import sys
from bisect import bisect_right
from dataclasses import dataclass

from redoscan import charset as cs
from redoscan import nfa
from redoscan import parser as rp

_NOT_BOUNDARY_MATCHES_EMPTY = sys.version_info >= (3, 14)


@dataclass(slots=True)
class Match:
    start: int
    end: int
    groups: tuple[tuple[int, int] | None, ...]
    steps: int  # how many NFA states were visited in total

    def span(self) -> tuple[int, int]:
        return self.start, self.end


class LinearRegex:
    """A compiled pattern with ``search``, ``match`` and ``fullmatch``."""

    def __init__(self, pattern: str | bytes, flags: int = 0, *, parsed: rp.Parsed | None = None):
        self.parsed = parsed if parsed is not None else rp.parse(pattern, flags)
        self.program = nfa.build(self.parsed)
        self.is_bytes = self.parsed.is_bytes
        self.steps = 0  # steps used by the most recent call, match or no match
        self._prepare(self.program)

    def _prepare(self, program: nfa.Program) -> None:
        for inst in program.insts:
            if inst.op == nfa.CHAR:
                flat = []
                for lo, hi in inst.set:
                    flat.append(lo)
                    flat.append(hi + 1)
                inst.arg = flat  # cp is in the set when bisect_right(flat, cp) is odd
            elif inst.op == nfa.LOOK:
                self._prepare(inst.arg[0])

    def _text(self, text: str | bytes) -> str:
        if self.is_bytes:
            if not isinstance(text, (bytes, bytearray)):
                raise TypeError("cannot use a bytes pattern on a string")
            return bytes(text).decode("latin-1")
        if not isinstance(text, str):
            raise TypeError("cannot use a string pattern on bytes")
        return text

    def search(self, text: str | bytes) -> Match | None:
        return self._run(self.program, self._text(text), 0, anchored=False, full=False)

    def match(self, text: str | bytes) -> Match | None:
        return self._run(self.program, self._text(text), 0, anchored=True, full=False)

    def fullmatch(self, text: str | bytes) -> Match | None:
        return self._run(self.program, self._text(text), 0, anchored=True, full=True)

    # ------------------------------------------------------------------
    def _assert(self, kind: str, text: str, i: int) -> bool:
        n = len(text)
        if kind == "bos":
            return i == 0
        if kind == "bol":
            return i == 0
        if kind == "bol_m":
            return i == 0 or text[i - 1] == "\n"
        if kind == "eos":
            return i == n
        if kind == "eol":
            return i == n or (i == n - 1 and text[i] == "\n")
        if kind == "eol_m":
            return i == n or text[i] == "\n"
        ascii_only = kind.endswith("_a")
        word = cs.ASCII_WORD if ascii_only else cs.unicode_word()
        before = i > 0 and cs.contains(word, ord(text[i - 1]))
        after = i < n and cs.contains(word, ord(text[i]))
        if kind.startswith("wordb"):
            return before != after
        if n == 0 and not _NOT_BOUNDARY_MATCHES_EMPTY:
            return False  # a quirk of re before Python 3.14: \B never matched an empty string
        return before == after

    def _look(self, arg, text: str, i: int) -> bool:
        program, ahead, negate, width = arg
        if ahead:
            found = self._run(program, text, i, anchored=True, full=False, nested=True) is not None
        elif i < width:
            found = False
        else:
            found = (
                self._run(program, text, i - width, anchored=True, full=False, end=i, nested=True) is not None
            )
        return found != negate

    def _run(self, program, text, start, *, anchored, full, end=None, nested=False) -> Match | None:
        insts = program.insts
        nslots = 2 * (program.groups + 1)
        n = len(text)
        stop = n if end is None else end  # a lookbehind must end exactly at ``end``
        steps = 0
        matched = None
        # A thread is (pc, capture slots). ``clist`` holds the threads waiting to
        # read text[i], in priority order.
        clist: list[tuple[int, tuple]] = []
        empty_caps = (None,) * nslots
        i = start
        while True:
            if matched is None and (i == start or not anchored):
                steps += self._add(insts, clist, 0, empty_caps, text, i, set(pc for pc, _ in clist))
            if not clist:
                if matched is not None or anchored or i >= stop:
                    break
                i += 1
                continue
            cp = ord(text[i]) if i < stop else -1
            nlist: list[tuple[int, tuple]] = []
            seen: set[int] = set()
            for pc, caps in clist:
                inst = insts[pc]
                steps += 1
                if inst.op == nfa.MATCH:
                    if (full and i != n) or (end is not None and i != stop):
                        continue
                    matched = (*caps[:1], i, *caps[2:])
                    break  # every thread after this one has lower priority
                if cp >= 0 and bisect_right(inst.arg, cp) & 1:
                    steps += self._add(insts, nlist, pc + 1, caps, text, i + 1, seen)
            clist = nlist
            if i >= stop:
                break
            i += 1
        if not nested:
            self.steps = steps
        if matched is None:
            return None
        groups = tuple(
            None
            if matched[2 * g] is None or matched[2 * g + 1] is None
            else (matched[2 * g], matched[2 * g + 1])
            for g in range(1, program.groups + 1)
        )
        return Match(matched[0], matched[1], groups, steps)

    def _add(self, insts, tlist, pc0, caps0, text, i, seen) -> int:
        """Follow every non-consuming edge from ``pc0`` and append the threads that stop on CHAR or MATCH."""
        steps = 0
        stack = [(pc0, caps0)]
        while stack:
            pc, caps = stack.pop()
            if pc in seen:
                continue
            seen.add(pc)
            steps += 1
            inst = insts[pc]
            op = inst.op
            if op == nfa.CHAR or op == nfa.MATCH:
                tlist.append((pc, caps))
            elif op == nfa.SPLIT:
                stack.append((inst.y, caps))
                stack.append((inst.x, caps))
            elif op == nfa.JMP:
                stack.append((inst.x, caps))
            elif op == nfa.SAVE:
                slot = inst.arg
                stack.append((pc + 1, (*caps[:slot], i, *caps[slot + 1 :])))
            elif op == nfa.ASSERT:
                if self._assert(inst.arg, text, i):
                    stack.append((pc + 1, caps))
            elif op == nfa.LOOK:
                if self._look(inst.arg, text, i):
                    stack.append((pc + 1, caps))
            elif op == nfa.COND:
                g = inst.arg
                done = 2 * g + 1 < len(caps) and caps[2 * g] is not None and caps[2 * g + 1] is not None
                stack.append((inst.x if done else inst.y, caps))
        return steps


def compile(pattern: str | bytes, flags: int = 0) -> LinearRegex:
    """Compile ``pattern`` for linear-time matching."""
    return LinearRegex(pattern, flags)
