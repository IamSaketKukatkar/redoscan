"""Find ambiguity in the NFA: the static half of the ReDoS check.

A backtracking matcher tries the paths through the NFA one by one. If a
string can be read along *many* different paths and then fails, the matcher
walks all of them. So the question "can this regex be slow?" becomes "how
many paths can one string have?", which is the *degree of ambiguity* of the
NFA (Weideman, van der Merwe, Berglund and Watson, 2016):

* **EDA** (exponential degree of ambiguity): some state ``q`` has two
  different loops ``q -> q`` that read the same word ``w``. Reading ``w`` n
  times then has at least 2**n paths. Example: ``(a+)+`` or ``(a|a)*``.
* **IDA** (infinite, here: polynomial, degree of ambiguity): two different
  states ``p`` and ``q`` and one word ``w`` with a loop ``p -> p``, a path
  ``p -> q`` and a loop ``q -> q`` all reading ``w``. Reading ``w`` n times
  has about n paths (the switch from p to q can happen at any repetition).
  Example: ``\\d+\\d+$``.

Both are decided on *product* automata. The pair automaton runs two copies of
the NFA side by side on the same input; EDA exists exactly when a pair
``(q, q)`` can reach a pair of two different states and come back. IDA is
checked on triples: ``(p, p, q)`` must reach ``(p, q, q)``.

The analysis works on the character-consuming states ("positions") only.
Epsilon moves are folded into edges between positions, and we remember when
two *different* epsilon routes join the same two positions, because that is
ambiguity too: in ``(a*)*`` there is one position ``a``, and after reading an
``a`` the matcher can loop back through the inner star or through the outer
one.

Like the "simple analysis" of the paper, this ignores match priorities, so it
can over-report. redoscan never trusts it alone: every witness is turned into
an attack string and timed against the real engine (see ``confirm.py``).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from redoscan import charset as cs
from redoscan import nfa
from redoscan import parser as rp

START = -1
DEFAULT_BUDGET = 1_500_000
_EPS_BUDGET = 20_000
MAX_WITNESSES = 12
MAX_EDA_PER_LOOP = 3


@dataclass(slots=True)
class Witness:
    """Evidence of ambiguity: enough to build an attack string and to explain it."""

    kind: str  # "exponential" or "polynomial"
    via_search: bool  # True when one of the two loops is the restart loop of an unanchored search
    pivot: int  # instruction index of the looping position (p)
    second: int | None  # for polynomial: the second loop (q)
    prefix: str  # characters that bring the matcher from the start to the pivot
    pump: str  # the word w that has several paths
    paths: list[list[int]]  # the different position sequences that all read the pump
    reason: str = ""
    pump_sets: list = field(default_factory=list)  # the set of characters allowed at each pump position


@dataclass(slots=True)
class Analysis:
    program: nfa.Program
    positions: int
    witnesses: list[Witness] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    budget_exceeded: bool = False
    degree_hint: int = 1  # 1 = linear; n = polynomial of degree n predicted
    work: int = 0  # product states expanded


class _Budget:
    def __init__(self, limit: int):
        self.left = limit
        self.used = 0
        self.exceeded = False

    def spend(self, n: int = 1) -> bool:
        self.used += n
        self.left -= n
        if self.left < 0:
            self.exceeded = True
            return False
        return True


def _eps_targets(insts: list[nfa.Inst], start_pc: int) -> tuple[dict[int, list[tuple]], bool]:
    """All positions reachable from ``start_pc`` without consuming a character.

    Returns ``{target: [constraints, ...]}`` with one entry per distinct route
    (at most two are kept; two is already "ambiguous"). A route may not use
    the same branch of a split twice: that would be an empty loop iteration,
    which backtracking engines refuse to take. ``constraints`` is the tuple of
    zero-width assertions crossed on the way.
    """
    found: dict[int, list[tuple]] = {}
    used: set[tuple[int, int]] = set()
    budget = _EPS_BUDGET
    # An explicit stack, so a very long alternation cannot hit the recursion limit.
    # "take" marks a split branch as used, "undo" frees it once its subtree is done.
    stack: list[tuple] = [("go", start_pc, ())]
    while stack:
        frame = stack.pop()
        if frame[0] == "undo":
            used.discard(frame[1])
            continue
        if frame[0] == "take":
            _, edge, target, cons = frame
            if edge in used:
                continue
            used.add(edge)
            stack.append(("undo", edge))
            stack.append(("go", target, cons))
            continue
        _, pc, cons = frame
        budget -= 1
        if budget < 0:
            return found, True
        inst = insts[pc]
        op = inst.op
        if op == nfa.CHAR or op == nfa.MATCH:
            routes = found.setdefault(pc, [])
            if len(routes) < 2:
                routes.append(cons)
        elif op == nfa.SPLIT:
            stack.append(("take", (pc, 1), inst.y, cons))
            stack.append(("take", (pc, 0), inst.x, cons))
        elif op == nfa.JMP:
            stack.append(("go", inst.x, cons))
        elif op == nfa.SAVE:
            stack.append(("go", pc + 1, cons))
        elif op == nfa.ASSERT:
            stack.append(("go", pc + 1, (*cons, inst.arg)))
        # DEAD has no successors. LOOK and COND never appear in analysis programs.
    return found, False


def _wordness(ranges: cs.Ranges | None, ascii_only: bool) -> set[bool]:
    """Which of {word char, non-word char} a set contains. None stands for "edge of the text"."""
    if ranges is None:
        return {False}
    word = cs.ASCII_WORD if ascii_only else cs.unicode_word()
    out = set()
    if cs.intersect(ranges, word):
        out.add(True)
    if cs.intersect(ranges, cs.negate(word)):
        out.add(False)
    return out


def _feasible(kind: str, prev: cs.Ranges | None, nxt: cs.Ranges | None, at_start: bool, at_end: bool) -> bool:
    """Can assertion ``kind`` hold between a character from ``prev`` and one from ``nxt``?"""
    if kind == "bos" or kind == "bol":
        return at_start
    if kind == "bol_m":
        return at_start or (prev is not None and cs.contains(prev, 10))
    if kind == "eos":
        return at_end
    if kind == "eol" or kind == "eol_m":
        return at_end or (nxt is not None and cs.contains(nxt, 10))
    ascii_only = kind.endswith("_a")
    a = _wordness(None if at_start else prev, ascii_only)
    b = _wordness(None if at_end else nxt, ascii_only)
    if kind.startswith("wordb"):
        return any(x != y for x in a for y in b)
    return any(x == y for x in a for y in b)


class _Graph:
    """The NFA reduced to its positions, with multiplicities on the edges."""

    def __init__(self, program: nfa.Program):
        self.insts = program.insts
        self.accept = next(i for i, inst in enumerate(self.insts) if inst.op == nfa.MATCH)
        self.positions = [i for i, inst in enumerate(self.insts) if inst.op == nfa.CHAR]
        self.sets = {p: self.insts[p].set for p in self.positions}
        self.succ: dict[int, dict[int, int]] = {}
        self.eps_truncated = False
        cache: dict[int, dict[int, list[tuple]]] = {}
        for src in [START, *self.positions]:
            pc = 0 if src == START else src + 1
            if pc not in cache:
                cache[pc], truncated = _eps_targets(self.insts, pc)
                self.eps_truncated |= truncated
            prev = None if src == START else self.sets[src]
            out: dict[int, int] = {}
            for target, routes in cache[pc].items():
                at_end = target == self.accept
                nxt = None if at_end else self.sets[target]
                if not at_end and not nxt:
                    continue  # an empty class such as [^\x00-\U0010ffff] can never match
                count = 0
                for cons in routes:
                    if all(_feasible(k, prev, nxt, src == START, at_end) for k in cons):
                        count += 1
                if count:
                    out[target] = count
            self.succ[src] = out
        self.mask = self._masks()
        self.pred: dict[int, set[int]] = {}
        for src, out in self.succ.items():
            for target in out:
                self.pred.setdefault(target, set()).add(src)

    def _masks(self) -> dict[int, int]:
        """One integer per position, with one bit per elementary interval of the alphabet.

        Two positions can read a common character exactly when their masks share
        a bit. Testing that is a single integer AND, which is what makes the
        product searches below fast enough for patterns with hundreds of states.
        """
        cuts = sorted({b for ranges in set(self.sets.values()) for lo, hi in ranges for b in (lo, hi + 1)})
        index = {cut: i for i, cut in enumerate(cuts)}
        by_set: dict[cs.Ranges, int] = {}
        out = {}
        for p, ranges in self.sets.items():
            m = by_set.get(ranges)
            if m is None:
                m = 0
                for lo, hi in ranges:
                    first, last = index[lo], index[hi + 1]
                    m |= ((1 << (last - first)) - 1) << first
                by_set[ranges] = m
            out[p] = m
        return out

    def scc(self) -> list[list[int]]:
        """Tarjan's algorithm (iterative) over the positions; returns the components that contain a cycle."""
        index: dict[int, int] = {}
        low: dict[int, int] = {}
        on_stack: set[int] = set()
        stack: list[int] = []
        result = []
        counter = 0
        for root in self.positions:
            if root in index:
                continue
            work = [(root, iter([t for t in self.succ[root] if t != self.accept]))]
            index[root] = low[root] = counter
            counter += 1
            stack.append(root)
            on_stack.add(root)
            while work:
                node, it = work[-1]
                advanced = False
                for nxt in it:
                    if nxt not in index:
                        index[nxt] = low[nxt] = counter
                        counter += 1
                        stack.append(nxt)
                        on_stack.add(nxt)
                        work.append((nxt, iter([t for t in self.succ[nxt] if t != self.accept])))
                        advanced = True
                        break
                    if nxt in on_stack:
                        low[node] = min(low[node], index[nxt])
                if advanced:
                    continue
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
                if low[node] == index[node]:
                    comp = []
                    while True:
                        w = stack.pop()
                        on_stack.discard(w)
                        comp.append(w)
                        if w == node:
                            break
                    if len(comp) > 1 or node in self.succ[node]:
                        result.append(sorted(comp))
        return result

    def path(self, src: int, dst: int, allowed: set[int] | None = None) -> list[int] | None:
        """Shortest list of positions entered when walking from ``src`` to ``dst`` (at least one step)."""
        parent: dict[int, int] = {}
        queue = deque([src])
        while queue:
            node = queue.popleft()
            for nxt in self.succ.get(node, ()):
                if nxt == self.accept or (allowed is not None and nxt not in allowed):
                    continue
                if nxt == dst:
                    out = [dst]
                    while node != src:
                        out.append(node)
                        node = parent[node]
                    out.reverse()
                    return out
                if nxt not in parent and nxt != src:
                    parent[nxt] = node
                    queue.append(nxt)
        return None

    def word(self, positions: list[int]) -> str:
        return "".join(cs.pick(self.sets[p]) for p in positions)

    def reachable(self, sources: list[int], reverse: bool = False) -> set[int]:
        graph = self.pred if reverse else self.succ
        seen = set(sources)
        queue = deque(sources)
        while queue:
            node = queue.popleft()
            for nxt in graph.get(node, ()):
                if nxt != self.accept and nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        return seen


def _pair_sets(g: _Graph, node: tuple[int, int]) -> cs.Ranges:
    return cs.intersect(g.sets[node[0]], g.sets[node[1]])


def _find_eda(g: _Graph, comp: list[int], budget: _Budget):
    """Look for exponential ambiguity inside one strongly connected component.

    Returns a list of ``(pump sets, [path_a, path_b], pivot)``, shortest pump first, or None.
    """
    inside = set(comp)
    succ = {p: [t for t in g.succ[p] if t in inside] for p in comp}
    mask = g.mask
    # Case 1: two different epsilon routes between two positions on a cycle.
    for r in comp:
        for s in succ[r]:
            if g.succ[r][s] >= 2:
                back = [] if s == r else g.path(s, r, inside)
                if back is None:
                    continue
                cycle = [s, *back]
                return [([g.sets[p] for p in cycle], [cycle, cycle], r)]
    if len(comp) < 2:
        return None
    # Case 2: the pair automaton, two copies of the NFA reading the same text.
    # A walk leaves the diagonal at a "fork": a state with two different successors
    # that can read the same character. From there both copies move in step. If
    # they can ever step onto one common state again, there are two different
    # walks between the same two states on the same text: exponential ambiguity.
    parent: dict[tuple[int, int], tuple | None] = {}
    origin: dict[tuple[int, int], int] = {}
    queue: deque[tuple[int, int]] = deque()
    for p in comp:
        targets = succ[p]
        if len(targets) < 2 or not budget.spend(len(targets) * len(targets) // 2):
            continue
        for i, a in enumerate(targets):
            ma = mask[a]
            for b in targets[i + 1 :]:
                if ma & mask[b]:
                    node = (a, b) if a < b else (b, a)
                    if node not in parent:
                        parent[node] = None
                        origin[node] = p
                        queue.append(node)
    succ_sets = {p: set(t) for p, t in succ.items()}
    closing = None
    while queue:
        node = queue.popleft()
        x, y = node
        common = succ_sets[x] & succ_sets[y]
        if common:
            closing = (node, min(common))
            break
        sx, sy = succ[x], succ[y]
        if not budget.spend(len(sx) * len(sy) + 1):
            return None
        for x2 in sx:
            mx = mask[x2]
            for y2 in sy:
                if x2 != y2 and mx & mask[y2]:
                    nxt = (x2, y2) if x2 < y2 else (y2, x2)
                    if nxt not in parent:
                        parent[nxt] = node
                        queue.append(nxt)
    if closing is None:
        return None
    # Rebuild the walk: fork state -> pairs -> the common state -> back to the fork state.
    node, meet = closing
    pairs = []
    cur = node
    while cur is not None:
        pairs.append(cur)
        root = cur
        cur = parent[cur]
    pairs.reverse()
    fork = origin[root]
    # ``pairs`` holds unordered pairs; walk them forward to give each copy a real path.
    path_a: list[int] = []
    path_b: list[int] = []
    pa = pb = fork
    for u, v in pairs:
        if u in g.succ[pa] and v in g.succ[pb]:
            pa, pb = u, v
        else:
            pa, pb = v, u
        path_a.append(pa)
        path_b.append(pb)
    sets = [_pair_sets(g, pair) for pair in pairs]
    sets.append(g.sets[meet])
    path_a.append(meet)
    path_b.append(meet)
    if meet != fork:
        back = g.path(meet, fork, inside)
        if back is None:  # pragma: no cover - same component, so a path exists
            return None
        sets.extend(g.sets[p] for p in back)
        path_a.extend(back)
        path_b.extend(back)
    hits = [(sets, [path_a, path_b], fork)]
    # That walk can be longer than needed, and its text may happen to contain the
    # very character that lets the pattern finish (a closing quote, say). Look for
    # the shortest walk from other pivots too and keep a few different ones: the
    # attack builder tries them all.
    small = _Budget(min(120_000, max(0, budget.left)))
    for r in dict.fromkeys([fork, meet, *comp[:40]]):
        found = _shortest_cycle(g, succ, r, small, len(sets) + 1)
        if found is not None:
            hits.append(found)
        if small.exceeded:
            break
    budget.used += small.used
    budget.left -= small.used
    hits.sort(key=lambda hit: len(hit[0]))
    distinct: dict[str, tuple] = {}
    for hit in hits:
        distinct.setdefault("".join(cs.pick(x) for x in hit[0]), hit)
    return list(distinct.values())[:MAX_EDA_PER_LOOP]


def _shortest_cycle(g: _Graph, succ: dict[int, list[int]], r: int, budget: _Budget, limit: int):
    """Shortest walk of the pair automaton from (r, r) back to (r, r) through two different states."""
    mask = g.mask
    start = (r, r, False)
    goal = (r, r, True)
    parent: dict[tuple, tuple | None] = {start: None}
    depth = {start: 0}
    queue = deque([start])
    while queue:
        state = queue.popleft()
        p, q, left = state
        if depth[state] + 1 >= limit:
            return None
        sp, sq = succ[p], succ[q]
        if not budget.spend(len(sp) * len(sq) + 1):
            return None
        for p2 in sp:
            mp = mask[p2]
            for q2 in sq:
                if not mp & mask[q2]:
                    continue
                nxt = (p2, q2, left or p2 != q2)
                if nxt in parent:
                    continue
                parent[nxt] = state
                depth[nxt] = depth[state] + 1
                if nxt == goal:
                    sets: list[cs.Ranges] = []
                    path_a: list[int] = []
                    path_b: list[int] = []
                    cur = nxt
                    while parent[cur] is not None:
                        sets.append(_pair_sets(g, (cur[0], cur[1])))
                        path_a.append(cur[0])
                        path_b.append(cur[1])
                        cur = parent[cur]
                    sets.reverse()
                    path_a.reverse()
                    path_b.reverse()
                    return sets, [path_a, path_b], r
                queue.append(nxt)
    return None


def _find_ida(g: _Graph, c1: list[int], c2: list[int], mid: set[int], budget: _Budget):
    """Look for p in c1, q in c2 and a word w with p->p, p->q and q->q all reading w."""
    in1, in2 = set(c1), set(c2)
    mask = g.mask
    succ1 = {p: [t for t in g.succ[p] if t in in1] for p in c1}
    succ2 = {p: [t for t in g.succ[p] if t in in2] for p in c2}
    succ_mid: dict[int, list[int]] = {}
    tried = 0
    for p in c1:
        for q in c2:
            if not mask[p] & mask[q]:
                continue
            tried += 1
            if tried > 16:
                return None
            start = (p, p, q)
            goal = (p, q, q)
            parent: dict[tuple[int, int, int], tuple[int, int, int] | None] = {start: None}
            queue = deque([start])
            while queue:
                node = queue.popleft()
                x, y, z = node
                sy = succ_mid.get(y)
                if sy is None:
                    sy = succ_mid[y] = [t for t in g.succ[y] if t in mid]
                sx, sz = succ1[x], succ2[z]
                if not budget.spend(len(sx) * len(sz) * len(sy) + 1):
                    return None
                for x2 in sx:
                    mx = mask[x2]
                    for z2 in sz:
                        mxz = mx & mask[z2]
                        if not mxz:
                            continue
                        for y2 in sy:
                            if not mxz & mask[y2]:
                                continue
                            nxt = (x2, y2, z2)
                            if nxt in parent:
                                continue
                            parent[nxt] = node
                            if nxt == goal:
                                chars: list[cs.Ranges] = []
                                paths: list[list[int]] = [[], [], []]
                                cur = nxt
                                while parent[cur] is not None:
                                    chars.append(
                                        cs.intersect(_pair_sets(g, (cur[0], cur[1])), g.sets[cur[2]])
                                    )
                                    for k in range(3):
                                        paths[k].append(cur[k])
                                    cur = parent[cur]
                                chars.reverse()
                                for k in range(3):
                                    paths[k].reverse()
                                return chars, paths, p, q
                            queue.append(nxt)
    return None


def analyse(parsed: rp.Parsed, *, search: bool = False, budget: int = DEFAULT_BUDGET) -> Analysis:
    """Build the NFA for ``parsed`` and list every ambiguity witness found.

    ``search=True`` analyses the pattern as ``re.search`` runs it: with a
    restart loop in front. Raises ``nfa.TooLarge`` for patterns over the cap.
    """
    program = nfa.build(parsed, for_analysis=True, search=search)
    g = _Graph(program)
    result = Analysis(program=program, positions=len(g.positions))
    result.notes.extend(program.approx)
    result.notes.extend(parsed.notes)
    if g.eps_truncated:
        result.notes.append("too many optional paths between two characters; some were not explored")
    spend = _Budget(budget)
    comps = g.scc()
    if not comps:
        return result
    loop = program.prefix_loop

    def prefix_to(pivot: int) -> str | None:
        if pivot == loop:
            return ""
        way = g.path(START, pivot)
        return None if way is None else g.word(way)

    for comp in comps:
        if comp == [loop]:
            continue
        for sets, paths, pivot in _find_eda(g, comp, spend) or ():
            prefix = prefix_to(pivot)
            if prefix is None:
                continue
            result.witnesses.append(
                Witness(
                    "exponential",
                    False,
                    pivot,
                    None,
                    prefix,
                    "".join(cs.pick(x) for x in sets),
                    paths,
                    "two different loops read the same text",
                    sets,
                )
            )

    reach = [g.reachable(comp) for comp in comps]
    coreach = [g.reachable(comp, reverse=True) for comp in comps]
    ida_edges: dict[int, set[int]] = {}
    poly: list[Witness] = []
    for i, c1 in enumerate(comps):
        for j, c2 in enumerate(comps):
            if i == j or c2[0] not in reach[i] or spend.exceeded:
                continue
            if len(poly) >= 4 * MAX_WITNESSES:
                break
            hit = _find_ida(g, c1, c2, reach[i] & coreach[j], spend)
            if hit is None:
                continue
            sets, paths, p, q = hit
            prefix = prefix_to(p)
            if prefix is None:
                continue
            ida_edges.setdefault(i, set()).add(j)
            poly.append(
                Witness(
                    "polynomial",
                    c1 == [loop],
                    p,
                    q,
                    prefix,
                    "".join(cs.pick(x) for x in sets),
                    paths,
                    "the search restarts at every position and overlaps a loop"
                    if c1 == [loop]
                    else "two loops in a row can read the same text",
                    sets,
                )
            )
    # Pattern-internal overlaps first, then the search-restart ones; short pumps first.
    poly.sort(key=lambda w: (w.via_search, len(w.pump), w.pivot, w.second or 0))
    result.witnesses.extend(poly)
    del result.witnesses[MAX_WITNESSES:]

    # Longest chain of overlapping loops: d loops in a chain predict a degree-d polynomial.
    memo: dict[int, int] = {}

    def chain(i: int, seen: frozenset = frozenset()) -> int:
        if i in memo:
            return memo[i]
        best = 1
        for j in ida_edges.get(i, ()):
            if j not in seen:
                best = max(best, 1 + chain(j, seen | {i}))
        memo[i] = best
        return best

    if ida_edges:
        try:
            result.degree_hint = max(chain(i) for i in ida_edges)
        except RecursionError:  # pragma: no cover - only for absurdly long chains
            result.degree_hint = 2
    result.budget_exceeded = spend.exceeded
    result.work = spend.used
    if spend.exceeded:
        result.notes.append("analysis budget exceeded; the result may be incomplete")
    return result
