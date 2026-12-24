"""A from-scratch parser for the regular expression syntax of Python's ``re``.

``parse(pattern, flags)`` returns a small tree of node objects. Nothing here
uses the private ``sre_parse`` module: the analysis must not depend on CPython
internals, and writing the parser is the only way to know exactly what each
construct means. The tests cross-check it against the real ``re.compile``.

Supported: literals, ``.``, character classes, ``\\d \\w \\s`` and their
negations, anchors (``^ $ \\A \\Z \\b \\B``), groups (capturing, named,
non-capturing, atomic), alternation, greedy / lazy / possessive quantifiers,
lookahead and lookbehind, backreferences (numbered and named), conditionals,
comments, inline and scoped flags, and VERBOSE mode.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field

from redoscan import charset as cs

# The same numeric values as the constants in the ``re`` module.
FLAG_I = 2
FLAG_L = 4
FLAG_M = 8
FLAG_S = 16
FLAG_U = 32
FLAG_X = 64
FLAG_A = 256
FLAG_LETTERS = {"i": FLAG_I, "L": FLAG_L, "m": FLAG_M, "s": FLAG_S, "u": FLAG_U, "x": FLAG_X, "a": FLAG_A}

MAX_REPEAT = 4294967295  # re's MAXREPEAT on 64-bit builds
MAX_PATTERN_LENGTH = 100_000


class RegexSyntaxError(ValueError):
    """The pattern is not a valid Python regular expression."""

    def __init__(self, msg: str, pos: int | None = None):
        super().__init__(msg if pos is None else f"{msg} at position {pos}")
        self.msg = msg
        self.pos = pos


@dataclass(slots=True)
class Empty:
    """Matches the empty string."""


@dataclass(slots=True)
class Chars:
    """One character out of a set (a literal is a set of size one)."""

    set: cs.Ranges
    span: tuple[int, int] = (0, 0)


@dataclass(slots=True)
class Cat:
    items: list


@dataclass(slots=True)
class Alt:
    items: list


@dataclass(slots=True)
class Repeat:
    item: object
    lo: int
    hi: int | None  # None means no upper limit
    greedy: bool = True
    possessive: bool = False
    span: tuple[int, int] = (0, 0)


@dataclass(slots=True)
class Group:
    item: object
    index: int | None  # None for (?:...)
    name: str | None = None


@dataclass(slots=True)
class Atomic:
    item: object


@dataclass(slots=True)
class Look:
    item: object
    ahead: bool
    negate: bool


@dataclass(slots=True)
class Assert:
    """A zero-width test: bol, bol_m, eol, eol_m, bos, eos, wordb, nwordb (+ ``_a`` for ASCII)."""

    kind: str


@dataclass(slots=True)
class Backref:
    index: int


@dataclass(slots=True)
class Cond:
    index: int
    yes: object
    no: object


@dataclass(slots=True)
class Parsed:
    """The result of parsing one pattern."""

    tree: object
    pattern: str
    flags: int
    is_bytes: bool
    groups: int
    names: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    has_backref: bool = False
    has_look: bool = False
    has_atomic: bool = False
    has_unbounded: bool = False
    max_bounded: int = 0


_OCT = "01234567"
_DIGITS = "0123456789"
_HEX = "0123456789abcdefABCDEF"
_WS = " \t\n\r\v\f"
_SIMPLE_ESCAPES = {"a": "\a", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}
_ASCII_LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


class _Parser:
    def __init__(self, pattern: str, flags: int, is_bytes: bool):
        self.p = pattern
        self.n = len(pattern)
        self.i = 0
        self.flags = flags
        self.is_bytes = is_bytes
        self.max_cp = 255 if is_bytes else cs.MAX_CP
        self.groups = 0
        self.open_groups: set[int] = set()
        self.names: dict[str, int] = {}
        self.notes: list[str] = []
        self.has_backref = False
        self.has_look = False
        self.has_atomic = False
        self.has_unbounded = False
        self.max_bounded = 0

    # ---- small helpers -------------------------------------------------
    def err(self, msg: str, pos: int | None = None) -> RegexSyntaxError:
        return RegexSyntaxError(msg, self.i if pos is None else pos)

    def peek(self) -> str:
        return self.p[self.i] if self.i < self.n else ""

    def take(self, s: str) -> bool:
        if self.p.startswith(s, self.i):
            self.i += len(s)
            return True
        return False

    @property
    def ascii(self) -> bool:
        return self.is_bytes or bool(self.flags & FLAG_A)

    def skip_verbose(self) -> None:
        if not self.flags & FLAG_X:
            return
        while self.i < self.n:
            ch = self.p[self.i]
            if ch in _WS:
                self.i += 1
            elif ch == "#":
                end = self.p.find("\n", self.i)
                self.i = self.n if end < 0 else end + 1
            else:
                return

    def chars(self, ranges: cs.Ranges, start: int) -> Chars:
        if self.flags & FLAG_I:
            ranges, exact = cs.case_closure(ranges)
            if not exact:
                self.note("IGNORECASE on a very large class is approximated (ASCII letters only)")
        return Chars(cs.clip(ranges, self.max_cp), (start, self.i))

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    # ---- grammar -------------------------------------------------------
    def parse_alt(self):
        items = [self.parse_cat()]
        while self.take("|"):
            items.append(self.parse_cat())
        return items[0] if len(items) == 1 else Alt(items)

    def parse_cat(self):
        items = []
        while True:
            self.skip_verbose()
            ch = self.peek()
            if ch in ("", "|", ")"):
                break
            start = self.i
            atom = self.parse_atom()
            if atom is None:  # a comment or a flag group produced nothing
                continue
            self.skip_verbose()
            quant = self.parse_quantifier()
            if quant is not None:
                if isinstance(atom, (Assert, Empty)):
                    raise self.err("nothing to repeat", start)
                lo, hi, greedy, possessive = quant
                atom = Repeat(atom, lo, hi, greedy, possessive, (start, self.i))
                if hi is None:
                    self.has_unbounded = True
                else:
                    self.max_bounded = max(self.max_bounded, hi)
                self.skip_verbose()
                if self.peek() in ("*", "+", "?") or self._looks_like_counted():
                    raise self.err("multiple repeat")
            items.append(atom)
        if not items:
            return Empty()
        return items[0] if len(items) == 1 else Cat(items)

    def _looks_like_counted(self) -> bool:
        if self.peek() != "{":
            return False
        save = self.i
        ok = self._counted() is not None
        self.i = save
        return ok

    def _counted(self) -> tuple[int, int | None] | None:
        """Parse ``{m}``, ``{m,}``, ``{,n}`` or ``{m,n}``; None (and no movement) if it is a literal."""
        save = self.i
        self.i += 1
        if self.peek() == "}":
            self.i = save
            return None
        lo_s = self._digits()
        if self.take(","):
            hi_s = self._digits()
            has_comma = True
        else:
            hi_s = lo_s
            has_comma = False
        if not self.take("}") or (not lo_s and not has_comma):
            self.i = save
            return None
        lo = int(lo_s) if lo_s else 0
        hi = int(hi_s) if hi_s else None
        if lo >= MAX_REPEAT or (hi is not None and hi >= MAX_REPEAT):
            raise self.err("the repetition number is too large", save)
        if hi is not None and hi < lo:
            raise self.err("min repeat greater than max repeat", save)
        return lo, hi

    def _digits(self) -> str:
        start = self.i
        while self.i < self.n and self.p[self.i] in _DIGITS:
            self.i += 1
        return self.p[start : self.i]

    def parse_quantifier(self):
        ch = self.peek()
        if ch == "*":
            self.i += 1
            lo, hi = 0, None
        elif ch == "+":
            self.i += 1
            lo, hi = 1, None
        elif ch == "?":
            self.i += 1
            lo, hi = 0, 1
        elif ch == "{":
            counted = self._counted()
            if counted is None:
                return None
            lo, hi = counted
        else:
            return None
        if self.take("?"):
            return lo, hi, False, False
        if self.take("+"):
            self.has_atomic = True
            return lo, hi, True, True
        return lo, hi, True, False

    def parse_atom(self):
        start = self.i
        ch = self.p[self.i]
        if ch == "(":
            return self.parse_group()
        if ch == "[":
            return self.parse_class()
        if ch == "\\":
            return self.parse_escape()
        self.i += 1
        if ch == ".":
            if self.flags & FLAG_S:
                return Chars(cs.clip(cs.ANY, self.max_cp), (start, self.i))
            return Chars(cs.negate(cs.NEWLINE, self.max_cp), (start, self.i))
        if ch == "^":
            return Assert("bol_m" if self.flags & FLAG_M else "bol")
        if ch == "$":
            return Assert("eol_m" if self.flags & FLAG_M else "eol")
        if ch in "*+?":
            raise self.err("nothing to repeat", start)
        if ch == "{":
            self.i = start
            if self._counted() is not None:
                raise self.err("nothing to repeat", start)
            self.i = start + 1
        if ord(ch) > self.max_cp:
            raise self.err("bytes patterns can only contain ASCII or \\x escapes", start)
        return self.chars(((ord(ch), ord(ch)),), start)

    # ---- groups --------------------------------------------------------
    def parse_group(self):
        start = self.i
        self.i += 1  # (
        if not self.take("?"):
            return self._capture(None, start)
        ch = self.peek()
        if ch == ":":
            self.i += 1
            return Group(self._body(start, self.flags), None)
        if ch == "P":
            self.i += 1
            if self.take("<"):
                name = self._name(">")
                if name in self.names:
                    raise self.err(f"redefinition of group name {name!r}", start)
                return self._capture(name, start)
            if self.take("="):
                name = self._name(")")
                if name not in self.names:
                    raise self.err(f"unknown group name {name!r}", start)
                return self._backref(self.names[name], start)
            raise self.err("unknown extension ?P" + self.peek(), start)
        if ch == "#":
            end = self.p.find(")", self.i)
            if end < 0:
                raise self.err("missing ), unterminated comment", start)
            self.i = end + 1
            return None
        if ch in ("=", "!"):
            self.i += 1
            self.has_look = True
            return Look(self._body(start, self.flags), True, ch == "!")
        if ch == "<":
            self.i += 1
            nxt = self.peek()
            if nxt not in ("=", "!"):
                raise self.err("unknown extension ?<" + nxt, start)
            self.i += 1
            self.has_look = True
            return Look(self._body(start, self.flags), False, nxt == "!")
        if ch == ">":
            self.i += 1
            self.has_atomic = True
            return Atomic(self._body(start, self.flags))
        if ch == "(":
            self.i += 1
            return self._conditional(start)
        if ch in FLAG_LETTERS or ch == "-":
            return self._flag_group(start)
        raise self.err("unknown extension ?" + ch, start)

    def _name(self, terminator: str) -> str:
        end = self.p.find(terminator, self.i)
        if end < 0:
            raise self.err("missing " + terminator + ", unterminated name")
        name = self.p[self.i : end]
        if not name.isidentifier() or (self.is_bytes and not name.isascii()):
            raise self.err(f"bad character in group name {name!r}")
        self.i = end + 1
        return name

    def _capture(self, name: str | None, start: int):
        self.groups += 1
        index = self.groups
        if name is not None:
            self.names[name] = index
        self.open_groups.add(index)
        body = self._body(start, self.flags)
        self.open_groups.discard(index)
        return Group(body, index, name)

    def _body(self, start: int, inner_flags: int):
        """Parse up to the closing parenthesis; flags set inside do not leak out."""
        outer = self.flags
        self.flags = inner_flags
        tree = self.parse_alt()
        self.flags = outer
        if not self.take(")"):
            raise self.err("missing ), unterminated subpattern", start)
        return tree

    def _backref(self, index: int, start: int):
        if index in self.open_groups:
            raise self.err("cannot refer to an open group", start)
        self.has_backref = True
        return Backref(index)

    def _conditional(self, start: int):
        ref = self._name_or_number(")")
        if ref.isdigit():
            index = int(ref)
            if index == 0:
                raise self.err("bad group number", start)
            if index > self.groups:
                raise self.err(f"invalid group reference {index}", start)
        elif ref in self.names:
            index = self.names[ref]
        else:
            raise self.err(f"unknown group name {ref!r}", start)
        outer = self.flags
        yes = self.parse_cat()
        no: object = Empty()
        if self.take("|"):
            no = self.parse_cat()
            if self.peek() == "|":
                raise self.err("conditional backref with more than two branches")
        self.flags = outer
        if not self.take(")"):
            raise self.err("missing ), unterminated subpattern", start)
        self.has_backref = True
        return Cond(index, yes, no)

    def _name_or_number(self, terminator: str) -> str:
        end = self.p.find(terminator, self.i)
        if end < 0:
            raise self.err("missing " + terminator + ", unterminated name")
        ref = self.p[self.i : end]
        if not ref or not (ref.isdigit() or ref.isidentifier()):
            raise self.err(f"bad character in group name {ref!r}")
        self.i = end + 1
        return ref

    def _flag_group(self, start: int):
        add = remove = 0
        negative = False
        while True:
            ch = self.peek()
            if ch == "":
                raise self.err("missing -, : or )")
            self.i += 1
            if ch == ")":
                if negative or remove:
                    raise self.err("missing :")
                self._check_flags(add, 0)
                # A global flag group: it applies from here to the end of the pattern.
                self.flags |= add
                if start != 0:
                    self.note("inline flags not at the start are treated as applying from that point on")
                return None
            if ch == ":":
                self._check_flags(add, remove)
                return Group(self._body(start, (self.flags | add) & ~remove), None)
            if ch == "-":
                if negative:
                    raise self.err("missing flag")
                negative = True
                continue
            if ch not in FLAG_LETTERS:
                raise self.err("unknown flag" if ch.isalpha() else "missing -, : or )")
            if negative:
                if ch in "aLu":
                    raise self.err("bad inline flags: cannot turn off flags 'a', 'u' and 'L'")
                remove |= FLAG_LETTERS[ch]
            else:
                add |= FLAG_LETTERS[ch]

    def _check_flags(self, add: int, remove: int) -> None:
        if add & remove:
            raise self.err("bad inline flags: flag turned on and off")
        if self.is_bytes and add & FLAG_U:
            raise self.err("bad inline flags: cannot use 'u' flag with a bytes pattern")
        if not self.is_bytes and add & FLAG_L:
            raise self.err("bad inline flags: cannot use 'L' flag with a str pattern")
        if bin(add & (FLAG_A | FLAG_U | FLAG_L)).count("1") > 1:
            raise self.err("bad inline flags: flags 'a', 'u' and 'L' are incompatible")

    # ---- escapes -------------------------------------------------------
    def parse_escape(self):
        start = self.i
        self.i += 1
        if self.i >= self.n:
            raise self.err("bad escape (end of pattern)", start)
        ch = self.p[self.i]
        self.i += 1
        if ch == "A":
            return Assert("bos")
        if ch in "Zz":
            return Assert("eos")
        if ch == "b":
            return Assert("wordb_a" if self.ascii else "wordb")
        if ch == "B":
            return Assert("nwordb_a" if self.ascii else "nwordb")
        if ch in "dswDSW":
            return Chars(self._category(ch), (start, self.i))
        if ch in _DIGITS:
            return self._digit_escape(ch, start)
        return self.chars(self._char_escape(ch, start, in_class=False), start)

    def _category(self, ch: str) -> cs.Ranges:
        base = cs.category(ch.lower(), self.ascii)
        if ch.isupper():
            base = cs.negate(base)
        return cs.clip(base, self.max_cp)

    def _digit_escape(self, ch: str, start: int):
        if ch == "0":
            return self.chars(self._octal(ch, 2, start), start)
        nxt = self.peek()
        if nxt and nxt in _DIGITS:
            third = self.p[self.i + 1] if self.i + 1 < self.n else ""
            if ch in _OCT and nxt in _OCT and third and third in _OCT:
                self.i += 2
                value = int(ch + nxt + third, 8)
                if value > 0o377:
                    raise self.err("octal escape value outside of range 0-0o377", start)
                return self.chars(((value, value),), start)
            self.i += 1
            ch += nxt
        index = int(ch)
        if index > self.groups:
            raise self.err(f"invalid group reference {index}", start)
        return self._backref(index, start)

    def _octal(self, first: str, more: int, start: int) -> cs.Ranges:
        digits = first
        while more and self.peek() and self.peek() in _OCT:
            digits += self.peek()
            self.i += 1
            more -= 1
        value = int(digits, 8)
        if value > 0o377:
            raise self.err("octal escape value outside of range 0-0o377", start)
        return ((value, value),)

    def _hex(self, count: int, start: int) -> int:
        text = self.p[self.i : self.i + count]
        if len(text) != count or any(c not in _HEX for c in text):
            raise self.err("incomplete escape " + self.p[start : self.i + len(text)], start)
        self.i += count
        return int(text, 16)

    def _char_escape(self, ch: str, start: int, in_class: bool) -> cs.Ranges:
        """An escape that stands for exactly one character."""
        if ch in _SIMPLE_ESCAPES:
            cp = ord(_SIMPLE_ESCAPES[ch])
        elif ch == "b" and in_class:
            cp = 8
        elif ch == "x":
            cp = self._hex(2, start)
        elif ch == "u" and not self.is_bytes:
            cp = self._hex(4, start)
        elif ch == "U" and not self.is_bytes:
            cp = self._hex(8, start)
            if cp > cs.MAX_CP:
                raise self.err("bad escape " + self.p[start : self.i], start)
        elif ch == "N" and not self.is_bytes:
            if not self.take("{"):
                raise self.err("missing {", start)
            end = self.p.find("}", self.i)
            if end < 0:
                raise self.err("missing }, unterminated name", start)
            name = self.p[self.i : end]
            self.i = end + 1
            try:
                cp = ord(unicodedata.lookup(name))
            except KeyError:
                raise self.err(f"undefined character name {name!r}", start) from None
        elif ch in _ASCII_LETTERS:
            raise self.err("bad escape \\" + ch, start)
        else:
            cp = ord(ch)
        if cp > self.max_cp:
            raise self.err("character outside the range of a bytes pattern", start)
        return ((cp, cp),)

    # ---- character classes ---------------------------------------------
    def parse_class(self):
        start = self.i
        self.i += 1  # [
        negated = self.take("^")
        ranges: list[tuple[int, int]] = []
        first = True
        while True:
            if self.i >= self.n:
                raise self.err("unterminated character set", start)
            if self.peek() == "]" and not first:
                self.i += 1
                break
            first = False
            lo = self._class_item(start)
            if self.peek() == "-" and self.i + 1 < self.n and self.p[self.i + 1] != "]":
                dash = self.i
                self.i += 1
                hi = self._class_item(start)
                if len(lo) != 1 or lo[0][0] != lo[0][1] or len(hi) != 1 or hi[0][0] != hi[0][1]:
                    raise self.err("bad character range " + self.p[dash - 1 : self.i], dash)
                if hi[0][0] < lo[0][0]:
                    raise self.err("bad character range " + self.p[dash - 1 : self.i], dash)
                ranges.append((lo[0][0], hi[0][0]))
            else:
                ranges.extend(lo)
        result = cs.normalize(ranges)
        if self.flags & FLAG_I:
            result, exact = cs.case_closure(result)
            if not exact:
                self.note("IGNORECASE on a very large class is approximated (ASCII letters only)")
        if negated:
            result = cs.negate(result)
        return Chars(cs.clip(result, self.max_cp), (start, self.i))

    def _class_item(self, class_start: int) -> cs.Ranges:
        start = self.i
        ch = self.p[self.i]
        self.i += 1
        if ch != "\\":
            if ord(ch) > self.max_cp:
                raise self.err("bytes patterns can only contain ASCII or \\x escapes", start)
            return ((ord(ch), ord(ch)),)
        if self.i >= self.n:
            raise self.err("unterminated character set", class_start)
        ch = self.p[self.i]
        self.i += 1
        if ch in "dswDSW":
            return self._category(ch)
        if ch in _OCT:
            return self._octal(ch, 2, start)
        if ch in _DIGITS:
            raise self.err("bad escape \\" + ch, start)
        return self._char_escape(ch, start, in_class=True)


def parse(pattern: str | bytes, flags: int = 0) -> Parsed:
    """Parse ``pattern`` the way ``re.compile(pattern, flags)`` would read it."""
    is_bytes = isinstance(pattern, (bytes, bytearray))
    if is_bytes:
        text = bytes(pattern).decode("latin-1")
    elif isinstance(pattern, str):
        text = pattern
    else:
        raise TypeError("pattern must be str or bytes")
    if len(text) > MAX_PATTERN_LENGTH:
        raise RegexSyntaxError(f"pattern longer than {MAX_PATTERN_LENGTH} characters")
    flags = int(flags)
    if is_bytes and flags & FLAG_U:
        raise RegexSyntaxError("cannot use UNICODE flag with a bytes pattern")
    if not is_bytes and flags & FLAG_L:
        raise RegexSyntaxError("cannot use LOCALE flag with a str pattern")
    if flags & FLAG_A and flags & FLAG_U:
        raise RegexSyntaxError("ASCII and UNICODE flags are incompatible")
    parser = _Parser(text, flags, is_bytes)
    if flags & FLAG_L:
        parser.note("LOCALE flag: classes are analysed with ASCII meaning")
    try:
        tree = parser.parse_alt()
    except RecursionError:
        raise RegexSyntaxError("pattern is nested too deeply to analyse") from None
    if parser.i < parser.n:
        if parser.peek() == ")":
            raise RegexSyntaxError("unbalanced parenthesis", parser.i)
        raise RegexSyntaxError("unexpected character", parser.i)  # pragma: no cover
    return Parsed(
        tree=tree,
        pattern=text,
        flags=parser.flags,
        is_bytes=is_bytes,
        groups=parser.groups,
        names=parser.names,
        notes=parser.notes,
        has_backref=parser.has_backref,
        has_look=parser.has_look,
        has_atomic=parser.has_atomic,
        has_unbounded=parser.has_unbounded,
        max_bounded=parser.max_bounded,
    )
