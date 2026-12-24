"""Find regular expressions in Python source code without running it.

The file is parsed with ``ast``. Three kinds of call are recognised:

1. functions of the ``re`` module: ``re.compile``, ``re.search``, ``re.match``,
   ``re.fullmatch``, ``re.sub``, ``re.subn``, ``re.split``, ``re.findall`` and
   ``re.finditer``, also through ``import re as x`` and ``from re import ...``;
2. any call with a keyword argument named ``regex``, ``regexp`` or ``pattern``
   whose value is a string (``RegexValidator(regex=...)``, ``Field(pattern=...)``);
3. nothing else: a pattern built at run time cannot be known statically.

A pattern argument is resolved if it is a string literal, a concatenation of
literals, or a name that is assigned exactly one such value in the module or
in the enclosing function. Everything else is counted as "dynamic" and
skipped, never guessed.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
import warnings
from dataclasses import dataclass, field

RE_FUNCTIONS = {
    # name: (mode, index of the flags argument when given by position)
    "compile": ("search", 1),
    "search": ("search", 2),
    "match": ("match", 2),
    "fullmatch": ("fullmatch", 2),
    "sub": ("search", 4),
    "subn": ("search", 4),
    "split": ("search", 3),
    "findall": ("search", 2),
    "finditer": ("search", 2),
}
REGEX_KEYWORDS = ("regex", "regexp", "pattern")
FLAG_NAMES = {
    "I": 2,
    "IGNORECASE": 2,
    "L": 4,
    "LOCALE": 4,
    "M": 8,
    "MULTILINE": 8,
    "S": 16,
    "DOTALL": 16,
    "U": 32,
    "UNICODE": 32,
    "X": 64,
    "VERBOSE": 64,
    "A": 256,
    "ASCII": 256,
    "NOFLAG": 0,
}
_SUPPRESS = re.compile(r"#\s*redoscan:\s*ignore(?:\[([A-Za-z0-9_,\s]*)\])?")
_META = set("*+?{[(\\|^$.")


@dataclass(slots=True)
class Occurrence:
    """One place in a file where a regex literal is used."""

    line: int
    col: int
    end_line: int
    call: str  # for example "re.compile" or "regex="
    pattern: str | bytes
    flags: int
    mode: str
    notes: list[str] = field(default_factory=list)
    suppressed: frozenset[str] | None = None  # None: not suppressed; empty set: all rules


@dataclass(slots=True)
class FileScan:
    occurrences: list[Occurrence] = field(default_factory=list)
    dynamic: int = 0  # regex calls whose pattern could not be resolved
    error: str | None = None


_UNRESOLVED = object()


class _Constants:
    """Names bound exactly once to a string, bytes or int expression, per scope."""

    def __init__(self) -> None:
        self.values: dict[str, ast.expr] = {}
        self.blocked: set[str] = set()

    def bind(self, name: str, value: ast.expr | None) -> None:
        if name in self.values or name in self.blocked or value is None:
            self.values.pop(name, None)
            self.blocked.add(name)
        else:
            self.values[name] = value

    def collect(self, body: list[ast.stmt]) -> None:
        """Record assignments in this scope (not inside nested functions or classes)."""
        stack: list[ast.AST] = list(body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                self.blocked.add(getattr(node, "name", ""))
                continue
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._target(target, node.value if len(node.targets) == 1 else None)
            elif isinstance(node, ast.AnnAssign):
                self._target(node.target, node.value)
            elif isinstance(node, (ast.AugAssign, ast.NamedExpr, ast.For, ast.AsyncFor, ast.comprehension)):
                self._target(node.target, None)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        self._target(item.optional_vars, None)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    self.blocked.add((alias.asname or alias.name).split(".")[0])
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                self.blocked.update(node.names)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                self.blocked.add(node.name)
            stack.extend(ast.iter_child_nodes(node))

    def _target(self, target: ast.AST, value: ast.expr | None) -> None:
        if isinstance(target, ast.Name):
            self.bind(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._target(element, None)
        elif isinstance(target, ast.Starred):
            self._target(target.value, None)


class _Finder(ast.NodeVisitor):
    def __init__(self) -> None:
        self.re_modules: set[str] = set()
        self.re_functions: dict[str, str] = {}
        self.re_flags: dict[str, int] = {}
        self.scopes: list[_Constants] = []
        self.out = FileScan()
        self.depth = 0

    # ---- imports -------------------------------------------------------
    def collect_imports(self, tree: ast.AST) -> None:
        """Find how the ``re`` module is imported, anywhere in the file."""
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "re":
                        self.re_modules.add(alias.asname or "re")
            elif isinstance(node, ast.ImportFrom) and node.module == "re" and node.level == 0:
                for alias in node.names:
                    if alias.name in RE_FUNCTIONS:
                        self.re_functions[alias.asname or alias.name] = alias.name
                    elif alias.name in FLAG_NAMES:
                        self.re_flags[alias.asname or alias.name] = FLAG_NAMES[alias.name]

    # ---- scopes --------------------------------------------------------
    def _scoped(self, node, body) -> None:
        scope = _Constants()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
                if a is not None:
                    scope.blocked.add(a.arg)
        scope.collect(body)
        self.scopes.append(scope)
        self.generic_visit(node)
        self.scopes.pop()

    def visit_Module(self, node: ast.Module) -> None:
        self._scoped(node, node.body)

    def visit_FunctionDef(self, node) -> None:
        self._scoped(node, node.body)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._scoped(node, node.body)

    # ---- resolving values ----------------------------------------------
    def lookup(self, name: str):
        for scope in reversed(self.scopes):
            if name in scope.values:
                return scope.values[name]
            if name in scope.blocked:
                return None
        return None

    def resolve(self, node: ast.AST | None, depth: int = 0):
        """The str/bytes value of an expression, or ``_UNRESOLVED``."""
        if node is None or depth > 20:
            return _UNRESOLVED
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            return node.value
        if isinstance(node, ast.JoinedStr):
            parts = []
            for value in node.values:
                if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
                    return _UNRESOLVED
                parts.append(value.value)
            return "".join(parts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.resolve(node.left, depth + 1)
            right = self.resolve(node.right, depth + 1)
            if left is _UNRESOLVED or right is _UNRESOLVED or type(left) is not type(right):
                return _UNRESOLVED
            if len(left) + len(right) > 200_000:
                return _UNRESOLVED
            return left + right
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return self._percent(node, depth)
        if isinstance(node, ast.Name):
            value = self.lookup(node.id)
            if value is not None:
                return self.resolve(value, depth + 1)
        return _UNRESOLVED

    def _percent(self, node: ast.BinOp, depth: int):
        """``"...%s..." % constants``: safe to evaluate because every operand is a known str/bytes/int."""
        left = self.resolve(node.left, depth + 1)
        if left is _UNRESOLVED:
            return _UNRESOLVED
        right = node.right
        if isinstance(right, ast.Tuple):
            args = tuple(self._operand(e, depth) for e in right.elts)
            if any(a is _UNRESOLVED for a in args):
                return _UNRESOLVED
        elif isinstance(right, ast.Dict):
            args = {}
            for key, value in zip(right.keys, right.values, strict=True):
                k = self._operand(key, depth)
                v = self._operand(value, depth)
                if k is _UNRESOLVED or v is _UNRESOLVED:
                    return _UNRESOLVED
                args[k] = v
        else:
            args = self._operand(right, depth)
            if args is _UNRESOLVED:
                return _UNRESOLVED
            args = (args,)
        try:
            result = left % args
        except (TypeError, ValueError, KeyError, OverflowError, MemoryError):
            return _UNRESOLVED
        return result if len(result) <= 200_000 else _UNRESOLVED

    def _operand(self, node: ast.AST | None, depth: int):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, int)
            and not isinstance(node.value, bool)
        ):
            return node.value if abs(node.value) < 10**9 else _UNRESOLVED
        if isinstance(node, ast.Name) and depth < 20:
            value = self.lookup(node.id)
            if value is not None:
                return self._operand(value, depth + 1)
        return self.resolve(node, depth + 1)

    def resolve_flags(self, node: ast.AST | None, depth: int = 0) -> int | None:
        """The integer value of a flags expression, or None if it is not known."""
        if node is None:
            return 0
        if depth > 20:
            return None
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, int)
            and not isinstance(node.value, bool)
        ):
            return node.value if 0 <= node.value < 1024 else None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id in self.re_modules and node.attr in FLAG_NAMES:
                return FLAG_NAMES[node.attr]
            return None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Attribute):
            # re.RegexFlag.IGNORECASE
            inner = node.value
            if (
                inner.attr == "RegexFlag"
                and isinstance(inner.value, ast.Name)
                and inner.value.id in self.re_modules
                and node.attr in FLAG_NAMES
            ):
                return FLAG_NAMES[node.attr]
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitOr, ast.Add)):
            left = self.resolve_flags(node.left, depth + 1)
            right = self.resolve_flags(node.right, depth + 1)
            return None if left is None or right is None else left | right
        if isinstance(node, ast.Name):
            value = self.lookup(node.id)
            if value is not None:
                return self.resolve_flags(value, depth + 1)
            return self.re_flags.get(node.id)  # from re import IGNORECASE
        return None

    # ---- calls ---------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = None
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id in self.re_modules
        ):
            if func.attr in RE_FUNCTIONS:
                name = func.attr
        elif isinstance(func, ast.Name) and func.id in self.re_functions:
            name = self.re_functions[func.id]
        if name is not None:
            self._re_call(node, name)
        else:
            self._keyword_call(node)
        self.generic_visit(node)

    def _re_call(self, node: ast.Call, name: str) -> None:
        mode, flag_index = RE_FUNCTIONS[name]
        keywords = {k.arg: k.value for k in node.keywords if k.arg}
        if any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
            self.out.dynamic += 1
            return
        pattern_node = node.args[0] if node.args else keywords.get("pattern")
        value = self.resolve(pattern_node)
        if value is _UNRESOLVED:
            self.out.dynamic += 1
            return
        flag_node = node.args[flag_index] if len(node.args) > flag_index else keywords.get("flags")
        flags = self.resolve_flags(flag_node)
        notes = []
        if flags is None:
            flags = 0
            notes.append("the flags argument could not be resolved; analysed without flags")
        if name == "compile":
            notes.append("compiled pattern: assumed to be used with search(), the most general case")
        self._add(node, f"re.{name}", value, flags, mode, notes)

    def _keyword_call(self, node: ast.Call) -> None:
        for keyword in node.keywords:
            if keyword.arg not in REGEX_KEYWORDS:
                continue
            value = self.resolve(keyword.value)
            if value is _UNRESOLVED or not value:
                continue
            text = value if isinstance(value, str) else value.decode("latin-1")
            if not _META.intersection(text):
                continue  # a plain word is far more likely a name or a glob than a regex
            notes = [f"assumed to be a regular expression because the argument is named {keyword.arg!r}"]
            self._add(node, f"{keyword.arg}=", value, 0, "search", notes, anchor=keyword.value)

    def _add(
        self, node: ast.Call, call: str, value, flags: int, mode: str, notes: list[str], anchor=None
    ) -> None:
        where = anchor if anchor is not None else node
        self.out.occurrences.append(
            Occurrence(
                line=where.lineno,
                col=where.col_offset + 1,
                end_line=getattr(node, "end_lineno", None) or where.lineno,
                call=call,
                pattern=value,
                flags=flags,
                mode=mode,
                notes=notes,
            )
        )


def _suppressions(text: str) -> dict[int, frozenset[str]]:
    """Map line number -> rule ids named in a ``# redoscan: ignore[...]`` comment (empty = all)."""
    found: dict[int, frozenset[str]] = {}
    if "redoscan" not in text:
        return found
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                m = _SUPPRESS.search(tok.string)
                if m:
                    rules = frozenset(r.strip().upper() for r in (m.group(1) or "").split(",") if r.strip())
                    found[tok.start[0]] = rules
    except (tokenize.TokenError, IndentationError, SyntaxError):
        for number, line in enumerate(text.splitlines(), 1):
            m = _SUPPRESS.search(line)
            if m:
                rules = frozenset(r.strip().upper() for r in (m.group(1) or "").split(",") if r.strip())
                found[number] = rules
    return found


def scan_source(text: str, filename: str = "<string>") -> FileScan:
    """Find every resolvable regex in one Python source text."""
    try:
        with warnings.catch_warnings():
            # The scanned file's own SyntaxWarnings (such as "invalid escape sequence") are not ours to print.
            warnings.simplefilter("ignore")
            tree = ast.parse(text, filename=filename)
    except SyntaxError as exc:
        return FileScan(error=f"not valid Python: {exc.msg} (line {exc.lineno})")
    except (ValueError, RecursionError, MemoryError) as exc:
        return FileScan(error=f"could not be parsed: {type(exc).__name__}")
    finder = _Finder()
    try:
        finder.collect_imports(tree)
        finder.visit(tree)
    except RecursionError:
        return FileScan(error="could not be analysed: code is nested too deeply")
    scan = finder.out
    marks = _suppressions(text)
    if marks:
        for occ in scan.occurrences:
            for line in range(min(occ.line, occ.end_line), occ.end_line + 1):
                if line in marks:
                    occ.suppressed = marks[line]
                    break
    scan.occurrences.sort(key=lambda o: (o.line, o.col))
    return scan
