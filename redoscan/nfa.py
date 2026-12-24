"""Thompson construction: turn a parsed regex into an epsilon-NFA.

The NFA is stored as a flat list of instructions, the form Ken Thompson's
1968 compiler and Rob Pike's VM use. Every instruction is one NFA state:

* ``CHAR``   consume one character from a set, then go to the next instruction
* ``SPLIT``  go to ``x`` or ``y`` without consuming (``x`` is tried first)
* ``JMP``    go to ``x`` without consuming
* ``SAVE``   record the current position in a capture slot
* ``ASSERT`` a zero-width test such as ``^`` or ``\\b``
* ``LOOK``   a lookahead / lookbehind, holding its own small program
* ``COND``   ``(?(1)yes|no)``: branch on whether a group has matched
* ``MATCH``  accept
* ``DEAD``   a state with no way out (end of an inlined lookahead body)

The same compiler serves two users, selected by ``for_analysis``:

* the linear-time matcher (``pike.py``) needs an *exact* program, so counted
  repeats are fully expanded and backreferences are refused;
* the ambiguity analysis (``ambiguity.py``) needs an *over-approximation* that
  stays small, so big counted repeats are widened to ``*``, a backreference is
  replaced by a copy of the group it refers to, and a lookahead body is
  inlined as an extra branch. Each of these is recorded in ``Program.approx``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from redoscan import charset as cs
from redoscan import parser as rp

CHAR, SPLIT, JMP, SAVE, ASSERT, LOOK, COND, MATCH, DEAD = range(9)
OP_NAMES = ["char", "split", "jmp", "save", "assert", "look", "cond", "match", "dead"]

MAX_INSTRUCTIONS_EXACT = 200_000
MAX_INSTRUCTIONS_ANALYSIS = 6_000
ANALYSIS_MIN_CAP = 40  # x{m,...}: at most this many mandatory copies are kept
ANALYSIS_OPTIONAL_CAP = 12  # x{m,n}: more optional copies than this become x*


class UnsupportedRegex(Exception):
    """The linear matcher cannot run this pattern (for example, it has a backreference)."""


class TooLarge(Exception):
    """The pattern expands to more NFA states than the configured cap."""


@dataclass(slots=True)
class Inst:
    op: int
    set: cs.Ranges = ()
    x: int = 0
    y: int = 0
    arg: object = None  # SAVE slot, ASSERT kind, LOOK (program, ahead, negate, width), COND group
    span: tuple[int, int] = (0, 0)  # where in the pattern text this state came from
    lazy: bool = False


@dataclass(slots=True)
class Program:
    insts: list[Inst]
    groups: int
    approx: list[str] = field(default_factory=list)
    prefix_loop: int | None = None  # index of the implicit "skip one character" state of a search

    def __len__(self) -> int:
        return len(self.insts)


class _Compiler:
    def __init__(self, parsed: rp.Parsed, for_analysis: bool, limit: int):
        self.parsed = parsed
        self.analysis = for_analysis
        self.limit = limit
        self.insts: list[Inst] = []
        self.approx: list[str] = []
        self.group_nodes: dict[int, object] = {}
        self.backref_depth = 0
        self._index_groups(parsed.tree)

    def _index_groups(self, node) -> None:
        stack = [node]
        while stack:
            n = stack.pop()
            if isinstance(n, rp.Group):
                if n.index is not None:
                    self.group_nodes[n.index] = n.item
                stack.append(n.item)
            elif isinstance(n, (rp.Cat, rp.Alt)):
                stack.extend(n.items)
            elif isinstance(n, (rp.Repeat, rp.Atomic, rp.Look)):
                stack.append(n.item)
            elif isinstance(n, rp.Cond):
                stack.extend((n.yes, n.no))

    def note(self, text: str) -> None:
        if text not in self.approx:
            self.approx.append(text)

    def emit(self, op: int, **kw) -> int:
        if len(self.insts) >= self.limit:
            raise TooLarge(f"pattern needs more than {self.limit} NFA states")
        self.insts.append(Inst(op, **kw))
        return len(self.insts) - 1

    def here(self) -> int:
        return len(self.insts)

    def split(self, greedy: bool) -> int:
        return self.emit(SPLIT, lazy=not greedy)

    def set_split(self, at: int, take: int, skip: int) -> None:
        """Point a split at the "enter the body" and "skip the body" targets in priority order."""
        inst = self.insts[at]
        if inst.lazy:
            inst.x, inst.y = skip, take
        else:
            inst.x, inst.y = take, skip

    # ------------------------------------------------------------------
    def compile(self, node) -> None:
        if isinstance(node, rp.Empty):
            return
        if isinstance(node, rp.Chars):
            self.emit(CHAR, set=node.set, span=node.span)
        elif isinstance(node, rp.Cat):
            for item in node.items:
                self.compile(item)
        elif isinstance(node, rp.Alt):
            self._alt(node.items)
        elif isinstance(node, rp.Repeat):
            self._repeat(node)
        elif isinstance(node, rp.Group):
            if node.index is None or self.backref_depth:
                self.compile(node.item)
            else:
                self.emit(SAVE, arg=2 * node.index)
                self.compile(node.item)
                self.emit(SAVE, arg=2 * node.index + 1)
        elif isinstance(node, rp.Atomic):
            if self.analysis:
                self.note("atomic group analysed as an ordinary group (may over-report)")
                self.compile(node.item)
            else:
                raise UnsupportedRegex("atomic groups are not supported by the linear matcher")
        elif isinstance(node, rp.Assert):
            self.emit(ASSERT, arg=node.kind)
        elif isinstance(node, rp.Look):
            self._look(node)
        elif isinstance(node, rp.Backref):
            self._backref(node)
        elif isinstance(node, rp.Cond):
            self._cond(node)
        else:  # pragma: no cover
            raise TypeError(f"unknown node {node!r}")

    def _alt(self, items: list) -> None:
        jumps = []
        for item in items[:-1]:
            s = self.emit(SPLIT)
            self.insts[s].x = self.here()
            self.compile(item)
            jumps.append(self.emit(JMP))
            self.insts[s].y = self.here()
        self.compile(items[-1])
        end = self.here()
        for j in jumps:
            self.insts[j].x = end

    def _repeat(self, node: rp.Repeat) -> None:
        lo, hi = node.lo, node.hi
        if node.possessive:
            if not self.analysis:
                raise UnsupportedRegex("possessive quantifiers are not supported by the linear matcher")
            self.note("possessive quantifier analysed as a greedy one (may over-report)")
        if self.analysis:
            if lo > ANALYSIS_MIN_CAP:
                # Weideman et al. do the same: a large counted repeat behaves like a loop
                # for all practical input sizes, so analyse it as one.
                self.note(f"repeat count {lo} analysed as {ANALYSIS_MIN_CAP} or more")
                lo, hi = ANALYSIS_MIN_CAP, None
            if hi is not None and hi - lo > ANALYSIS_OPTIONAL_CAP:
                self.note(f"bounded repeat {{{node.lo},{node.hi}}} analysed as unbounded")
                hi = None
        if hi is None:
            if lo == 0:
                # L1: split(body, out); body; jmp L1; out:
                head = self.split(node.greedy)
                body = self.here()
                self.compile(node.item)
                j = self.emit(JMP)
                self.insts[j].x = head
                self.set_split(head, body, self.here())
            else:
                for _ in range(lo - 1):
                    self.compile(node.item)
                # L1: body; split(L1, out); out:
                body = self.here()
                self.compile(node.item)
                tail = self.split(node.greedy)
                self.set_split(tail, body, self.here())
            return
        for _ in range(lo):
            self.compile(node.item)
        splits = []
        for _ in range(hi - lo):
            s = self.split(node.greedy)
            splits.append((s, self.here()))
            self.compile(node.item)
        end = self.here()
        for s, body in splits:
            self.set_split(s, body, end)

    def _look(self, node: rp.Look) -> None:
        if self.analysis:
            if not node.ahead:
                # Python requires a fixed-width lookbehind, so it cannot hide a loop.
                self.note("lookbehind treated as always true")
                return
            # Model (?=X)Y as (X<dead end> | Y): ambiguity inside X is still found, and
            # the "X must match here" condition on Y is dropped (an over-approximation).
            self.note("lookahead body analysed as a separate branch (may over-report)")
            s = self.emit(SPLIT)
            self.insts[s].x = self.here()
            self.backref_depth += 1  # no capture slots for the inlined copy
            self.compile(node.item)
            self.backref_depth -= 1
            self.emit(DEAD)
            self.insts[s].y = self.here()
            return
        sub = _Compiler(self.parsed, False, self.limit)
        sub.compile(node.item)
        sub.emit(MATCH)
        width = None
        if not node.ahead:
            lo, hi = width_range(node.item)
            if hi is None or lo != hi:
                raise UnsupportedRegex("look-behind requires fixed-width pattern")
            width = lo
        self.emit(LOOK, arg=(Program(sub.insts, self.parsed.groups), node.ahead, node.negate, width))

    def _backref(self, node: rp.Backref) -> None:
        if not self.analysis:
            raise UnsupportedRegex("backreferences cannot be matched in linear time")
        target = self.group_nodes.get(node.index)
        if target is None or self.backref_depth >= 2:
            self.note("backreference treated as matching nothing extra")
            return
        self.note("backreference analysed as a second copy of its group (may over-report)")
        self.backref_depth += 1
        try:
            self.compile(target)
        finally:
            self.backref_depth -= 1

    def _cond(self, node: rp.Cond) -> None:
        if self.analysis:
            self.note("conditional group analysed as a plain alternation (may over-report)")
            self._alt([node.yes, node.no])
            return
        c = self.emit(COND, arg=node.index)
        self.insts[c].x = self.here()
        self.compile(node.yes)
        j = self.emit(JMP)
        self.insts[c].y = self.here()
        self.compile(node.no)
        self.insts[j].x = self.here()


def width_range(node) -> tuple[int, int | None]:
    """The minimum and maximum number of characters a node can match (None = unbounded)."""
    if isinstance(node, rp.Chars):
        return 1, 1
    if isinstance(node, (rp.Empty, rp.Assert, rp.Look)):
        return 0, 0
    if isinstance(node, rp.Cat):
        lo, hi = 0, 0
        for item in node.items:
            a, b = width_range(item)
            lo += a
            hi = None if hi is None or b is None else hi + b
        return lo, hi
    if isinstance(node, rp.Alt):
        ranges = [width_range(item) for item in node.items]
        lo = min(a for a, _ in ranges)
        hi = None if any(b is None for _, b in ranges) else max(b for _, b in ranges)
        return lo, hi
    if isinstance(node, rp.Repeat):
        a, b = width_range(node.item)
        hi = None if node.hi is None or b is None else b * node.hi
        return a * node.lo, hi
    if isinstance(node, (rp.Group, rp.Atomic)):
        return width_range(node.item)
    if isinstance(node, rp.Cond):
        a1, b1 = width_range(node.yes)
        a2, b2 = width_range(node.no)
        return min(a1, a2), None if b1 is None or b2 is None else max(b1, b2)
    return 0, None  # backreference: unknown width


def build(
    parsed: rp.Parsed, *, for_analysis: bool = False, search: bool = False, limit: int | None = None
) -> Program:
    """Compile a parsed pattern.

    ``search=True`` puts the loop ``(any character)*?`` in front, which is how an
    unanchored ``re.search`` behaves: if the match fails at one start position
    the engine moves one character forward and tries again.
    """
    if limit is None:
        limit = MAX_INSTRUCTIONS_ANALYSIS if for_analysis else MAX_INSTRUCTIONS_EXACT
    comp = _Compiler(parsed, for_analysis, limit)
    prefix_loop = None
    try:
        if search:
            head = comp.emit(SPLIT, lazy=True)
            prefix_loop = comp.emit(
                CHAR, set=cs.clip(cs.ANY, 255 if parsed.is_bytes else cs.MAX_CP), span=(-1, -1)
            )
            j = comp.emit(JMP)
            comp.insts[j].x = head
            comp.set_split(head, prefix_loop, comp.here())
        comp.emit(SAVE, arg=0)
        comp.compile(parsed.tree)
        comp.emit(SAVE, arg=1)
        comp.emit(MATCH)
    except RecursionError:
        raise TooLarge("pattern is nested too deeply") from None
    return Program(comp.insts, parsed.groups, comp.approx, prefix_loop)
