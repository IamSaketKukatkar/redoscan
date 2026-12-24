# Walkthrough

This document explains every file in the project in plain English, in the
order the data flows through them. The last section has five questions an
interviewer might ask, with honest answers.

## The idea in one page

Python's `re` module is a *backtracking* matcher. When it reaches a choice
(take another round of a loop, or leave it?) it tries one option, and if the
rest of the pattern fails it comes back and tries the other. For most
patterns that is fast. For some patterns one piece of text can be read in many
different ways, and when the match is going to fail anyway the engine tries
every one of them. With `(a+)+$` and the text `aaaa...a!` the number of ways
doubles with every extra `a`.

redoscan finds those patterns in three steps:

1. **Static.** Parse the regex, turn it into a small state machine (an NFA),
   and search that machine for two different paths that read the same text.
2. **Attack.** Use the two paths to write a concrete input:
   a prefix, a piece that is repeated n times (the "pump"), and a suffix that
   makes the match fail.
3. **Dynamic.** Run the real `re` engine on that input for growing n, in a
   child process that can be killed, and look at how the time grows.

Only step 3 can turn a suspicion into an error. Step 1 is fast and catches
nearly everything, but it over-reports. Step 3 is the proof.

## The package: `redoscan/`

### `__init__.py`, `__main__.py`

`__init__.py` holds `__version__`. `__main__.py` lets you run
`python -m redoscan`; it only calls `cli.main()`.

### `charset.py` - sets of characters

Every state of the NFA reads "one character from a set". A set is stored as a
sorted tuple of `(low, high)` code-point ranges, for example `[a-z0-9]` is
`((48, 57), (97, 122))`. Tuples are hashable, so results can be cached.

- `normalize` sorts and merges ranges. `union`, `intersect`, `negate` do what
  their names say. `intersect` is the important one: two states can read the
  same character exactly when the intersection of their sets is not empty.
- `category("d" | "w" | "s", ascii_only)` gives the sets for `\d`, `\w`, `\s`.
  The Unicode versions are computed once by asking Python itself
  (`str.isdigit` and friends) about every code point, so they always agree
  with the interpreter that is running the tool. That one-off scan costs a
  fraction of a second.
- `case_closure` adds the other-case form of every character, for the
  IGNORECASE flag.
- `pick` chooses one readable character from a set (it prefers `a`, then
  digits, then other printable ASCII). Attack strings are built with it.
- `describe` prints a set in a short form such as `[a-z]` for messages.

### `parser.py` - the regex parser

A hand-written recursive-descent parser for Python's `re` syntax. It does not
use `re`'s private parser. `parse(pattern, flags)` returns a `Parsed` object
with the syntax tree, the final flags, the group names and a list of notes.

The tree uses eleven node types: `Empty`, `Chars` (one character from a
set), `Cat` (things in a row), `Alt` (a|b), `Repeat` (with `lo`, `hi`,
`greedy`, `possessive`), `Group`, `Atomic` `(?>...)`, `Look` (the four
lookarounds), `Assert` (`^ $ \A \Z \b \B`), `Backref` and `Cond`
(`(?(1)yes|no)`).

- `parse_alt`, `parse_cat`, `parse_quantifier`, `parse_atom` follow the grammar.
- `parse_group` handles everything that starts with `(?`: named groups,
  non-capturing groups, inline flags such as `(?i)` and scoped flags such as
  `(?i:...)` or `(?-i:...)`, comments, lookarounds, atomic groups,
  conditionals and named backreferences.
- `parse_escape` handles `\d`, `\x41`, `A`, `\N{...}`, octal escapes,
  numbered backreferences and so on. `parse_class` handles `[...]`.
- VERBOSE mode (whitespace and `#` comments are skipped) is handled in
  `skip_verbose`.
- Errors raise `RegexSyntaxError` with a position. The tests cross-check a
  long list of valid and invalid patterns against `re.compile` so that the
  parser accepts and rejects the same things.

### `nfa.py` - Thompson construction

`build(parsed)` turns the tree into a flat list of instructions, which is the
classic Thompson NFA written as a small program:

| instruction | meaning |
| --- | --- |
| `CHAR set` | read one character from the set, go to the next instruction |
| `SPLIT x y` | go to x or to y without reading; x is the preferred branch |
| `JMP x` | go to x |
| `SAVE n` | remember the current position in capture slot n |
| `ASSERT kind` | check `^`, `$`, `\b`... without reading |
| `LOOK`, `COND` | lookaround and conditional (used by the matcher only) |
| `MATCH`, `DEAD` | success, or a branch that can never succeed |

A loop `x*` is `L1: SPLIT L2 L3; L2: x; JMP L1; L3:`. A counted loop `x{2,4}`
is unrolled into two mandatory copies and two optional ones.

`build` has two modes:

- **Exact** (for the matcher): everything is compiled as written.
- **For analysis** (`for_analysis=True`): the things an automaton cannot
  express are approximated, and each approximation adds a note to the result:
  a lookahead body is added as an extra branch that ends in `DEAD`, a
  lookbehind is dropped, a backreference becomes a copy of its group, atomic
  groups and possessive quantifiers are treated like normal greedy ones, and
  large counts are shortened (`x{255}` becomes 40 copies followed by `x*`).
  With `search=True` a "skip one character and try again" loop is put in
  front, which models how `re.search` retries from every start position.

`width_range(node)` returns the shortest and longest text a node can match;
the benchmark uses it to detect loops whose body can be empty.

### `pike.py` - the linear-time matcher

`LinearRegex(pattern)` matches without backtracking. It keeps a list of
"threads", one per NFA state it could currently be in, and advances all of
them one input character at a time. Because a state is added to the list at
most once per character, the time is at most (pattern size x text length), no
matter what the pattern is. This is Thompson's algorithm in the form of Rob
Pike's VM, as described by Russ Cox, and it is how RE2 and Go avoid ReDoS.

- Threads are kept in priority order, so the first thread to reach `MATCH` is
  the same match a backtracking engine would report. That gives leftmost,
  greedy-or-lazy semantics and correct capture groups.
- `search`, `match`, `fullmatch` return a `Match` with `start`, `end`,
  `groups` and `steps` (how many thread steps were executed).
- Lookarounds are run as small sub-matches. Backreferences raise
  `UnsupportedRegex`: they cannot be matched in linear time.

It is used in two places: as an oracle when choosing attack strings ("does
this candidate match? if it does, it cannot force backtracking"), and by
`redoscan compare`.

### `ambiguity.py` - the static analysis

This is the core. `analyse(parsed, search=...)` returns an `Analysis` with a
list of `Witness` objects.

1. **Positions.** Only `CHAR` instructions matter. `_eps_targets` walks the
   non-reading instructions from each position and records which positions
   can come next. It also counts whether there are two *different* routes
   between the same two positions (capped at 2), because that is ambiguity
   too: `(a*)*` has one position, but two ways to loop back to it. Anchors and
   `\b` met on the way are checked by `_feasible` (for example, `^` in the
   middle of a text can only follow a newline in MULTILINE mode).
2. **Graph.** `_Graph` holds the edges, computes strongly connected
   components (`scc`, an iterative Tarjan) and gives every position a bitmask
   over the "elementary intervals" of the alphabet, so "can these two
   positions read a common character?" is one integer AND.
3. **Exponential ambiguity** (`_find_eda`). Inside one component, either an
   edge with two routes lies on a cycle, or the *pair automaton* finds it: two
   copies of the NFA read the same text, starting from one state, stepping to
   two different states, and later stepping back onto one common state. Two
   different walks between the same states on the same text, on a cycle, means
   the number of walks doubles with every repetition. `_shortest_cycle` then
   looks for a shorter pump.
4. **Polynomial ambiguity** (`_find_ida`). For two looping components where
   the first can reach the second: is there a text that can loop in the first,
   cross from the first to the second, and loop in the second, all at once? It
   searches triples `(p, p, q) -> (p, q, q)`.
5. **Budget.** `_Budget` counts work (including the inner loops) and stops
   the search when it is used up, with the note "analysis budget exceeded".
   This keeps a 3,000-state alternation from stalling a scan.

A witness stores the prefix that reaches the loop, the pump, the paths that
read it (for `explain`) and the character sets along the pump.

### `attack.py` - attack strings

`candidates(parsed, analysis, mode)` returns up to six `Attack` objects
(`prefix`, `pump`, `suffix`). For each witness it tries a few pumps
(`pumps()`: the plain one, and one that reuses the same character where the
sets allow it) and a few suffixes: a character no position can read
(`_outside_char`), characters the loop itself cannot read (`_rejected_chars`),
and a fixed list (`!`, newline, NUL...). In search mode it also tries putting
the suffix character in front, so the pattern cannot simply match at
position 0.

Each candidate is run through the linear matcher. Candidates that do not
match are tried first, because an input that matches usually returns quickly.

### `_worker.py` and `sandbox.py` - running `re` safely

`re` cannot be interrupted from inside Python: one match is one C call. So
the timing runs in a child process.

- `_worker.worker_main` is the child's main loop. It receives a job over a
  pipe, compiles the pattern with the real `re`, runs it on
  `prefix + pump*n + suffix` for each n, and sends back one timing per n. It
  measures CPU time where the clock is fine enough (so a busy machine does
  not inflate the numbers) and wall time otherwise (Windows).
- `sandbox.Sandbox` owns the child. It is started with the `spawn` method so
  behaviour is the same on Linux, macOS and Windows. Every wait on the pipe
  has a deadline. If one match takes longer than the step timeout the child
  is killed with `Process.kill()` and a fresh one is started for the next
  job. A killed step is itself strong evidence, and is recorded as a point
  "longer than the timeout".

### `confirm.py` - reading the growth curve

- `schedule` picks the values of n: every n from 1 to 32 (exponential
  blow-ups show up there), then growing by 25% up to the length limit
  (polynomial ones need long inputs).
- `classify` fits a line to log(time) against log(length) over the slow end
  of the curve. A slope of 6 or more, or a timeout on a short input, is
  **exponential**. A slope of 1.5 or more with a good fit is **polynomial**,
  and the slope is reported as the degree. Anything else is **unconfirmed**.
  At least one measurement must take 20 ms or more, so timer noise can never
  produce a finding.
- `confirm` tries the attacks in order and keeps the worst result.

### `engine.py` - one regex, start to finish

`static_check` runs parse -> NFA -> ambiguity -> attack candidates and returns
a `RegexResult`. `finish` adds the measurement and decides the rule:

| rule | meaning | level |
| --- | --- | --- |
| RDS001 | exponential backtracking, confirmed | error |
| RDS002 | polynomial backtracking, confirmed | error |
| RDS003 | quadratic rescan of an unanchored search, confirmed | warning |
| any | suspected by the static analysis but not confirmed | note |

RDS003 is the `\s+$` case: the pattern itself is not ambiguous, but
`re.search` restarts it from every position, which is quadratic. It is very
common and usually harmless on short inputs, so it is a warning, not an error.

### `source.py` - finding regexes in Python code

`scan_source(text)` parses a file with `ast` and returns `Occurrence`
objects. It never imports or runs the file.

- `_Finder.collect_imports` learns what `re` is called in this file
  (`import re as r`, `from re import compile as c`).
- `visit_Call` recognises `re.compile`, `search`, `match`, `fullmatch`, `sub`,
  `subn`, `split`, `findall`, `finditer`, and keyword arguments named
  `regex`, `regexp` or `pattern` on any call (the last only if the value
  looks like a regex).
- `resolve` turns the pattern argument into a string when it safely can: a
  literal, a name assigned exactly once to a literal, `+` between such values,
  `%` formatting with constant values, an f-string without fields. Anything
  else is counted as "non-literal" and left alone.
- `resolve_flags` does the same for `re.I | re.M` style flags.
- `_suppressions` uses `tokenize` to find real `# redoscan: ignore` comments
  (so the same words inside a string do not count).

### `scanner.py` - walking folders

`scan_paths(roots, ...)` returns a `ScanReport`.

- `iter_files` walks with `os.walk(followlinks=False)`. Links to folders are
  not entered. A link to a file is only read if its real path is still inside
  the folder being scanned. Folders such as `.git`, `.venv`, `node_modules`
  are skipped.
- `read_source` refuses files over the size cap, files with NUL bytes
  (binary) and files that do not decode with their declared encoding. Each
  skipped file is listed with the reason. Permission errors are a note, not a
  crash.
- Each distinct `(pattern, flags, mode)` is analysed once, however often it
  appears. `_confirm_all` then measures the flagged ones on a small pool of
  threads, each owning its own sandbox process.

### `reports/` - output

- `text.py`: the terminal report, grouped by level.
- `json_out.py`: everything as JSON (ASCII-safe).
- `sarif.py`: SARIF 2.1.0, with rule metadata, locations, stable fingerprints
  and `suppressions` for ignored findings, so GitHub code scanning can show it.
- `html.py`: one self-contained page. Every value goes through `html.escape`.
  The page has no scripts and a Content-Security-Policy of `default-src
  'none'` that allows only the one inline stylesheet, by its SHA-256 hash.

### `explain.py`

`render_explain` prints the witness in words: which state loops, the text
that can be read two ways, and the two paths. `compare` races `re` against the
linear matcher on the attack string and prints a table.

### `cli.py`

`argparse` with four subcommands: `scan`, `check`, `explain`, `compare`.
Every numeric flag is range-checked. Report files are written to a temporary
file and renamed, so a crash never leaves half a report; `-` means standard
output. Errors are one line on stderr. Exit codes: 0 clean, 1 findings,
2 usage error, 130 Ctrl-C.

## The benchmarks: `benchmarks/`

- `corpus.json`: 85 regexes from public sources, each with a URL and a label
  (vulnerable or safe). `run_corpus.py` runs the tool on them and writes a
  confusion matrix.
- `fetch_pypi.py`: downloads the newest release of each package in
  `top_packages.json` from PyPI (https only, two allowed hosts, size caps,
  SHA-256 check, retries with back-off) and unpacks only the `.py` files, with
  path-traversal checks. It refuses to write inside this repository.
- `ecosystem.py`: scans the standard library and the downloaded packages and
  writes totals. Details of individual findings go to a separate private file.
- `differential.py`: random patterns and texts, linear matcher against `re`.
- `throughput.py`: regexes per second for the static analysis.

## The tests: `tests/`

One file per module. They never use the network (`test_fetch_pypi.py` uses a
fake opener). Timing-based tests use patterns whose blow-up is far beyond any
noise (exponential), and the rule-mapping logic is tested with a fake sandbox
that returns exact curves.

## Five interview questions

**1. Why not just flag "a quantifier inside a quantifier"? That is what most
linters do.**

Because it is wrong in both directions. `(ab+)+` has nested quantifiers and is
perfectly safe: each `a` marks where a round starts, so there is only one way
to read the text. `(a|aa)+$` and `\d+\d+$` have no nested quantifier at all
and are slow. The real property is ambiguity: can one text be read along two
different paths? That is a question about the automaton, not about the
syntax, which is why the tool builds the NFA and searches a product of it
with itself.

**2. Your static analysis over-reports. In the corpus it flags regexes that
are safe. Why is that acceptable?**

It ignores two things the real engine does. First, priorities: with
`(a+)+` and no `$`, the engine takes the first path, succeeds, and never looks
at the others. Second, optimisations and atomic constructs: CPython merges
`(\w|\d)` into one set, and possessive quantifiers throw away the alternatives
on purpose. Modelling all of that exactly would mean re-implementing the
engine. Instead the static step is allowed to be generous, and nothing it says
is an error until the real engine has been timed on a real input. The cost is
that some true problems stay "unconfirmed" when the attack string is not good
enough; the README lists those misses.

**3. How do you know a slow measurement is exponential and not just a busy
machine?**

Three guards. The child measures CPU time, not wall time, where the platform
clock allows it. A verdict needs at least one point of 20 ms or more, far
above timer noise. And the verdict comes from the *shape* of many points:
the slope of log(time) against log(length). A background process makes points
noisy but does not make time double with every extra character. A result with
a poor fit is measured a second time. It is still a measurement, so the
degree can come out as 1.8 or 2.3 for a truly quadratic regex; the tool
reports what it measured rather than rounding to what theory says.

**4. What can the analysis not see?**

Regexes that are not literal in the source (built from user input or from
function calls) are counted but not analysed. Backreferences are not regular:
`(a+)\1` is treated as `(a+)(a+)`, which is an approximation. Lookbehinds
are ignored and lookahead bodies are analysed as if they consumed text.
Very large patterns stop at a work budget. And the tool only knows CPython's
`re`; the third-party `regex` module and other languages have different
engines.

**5. If you had to make `re` itself safe, what would you do?**

There are two known routes. One is to change the algorithm: simulate the NFA
(or build a DFA lazily) so that time is linear in the input, which is what
RE2, Go and Rust's regex crate do, and what `pike.py` shows in 200 lines. The
price is that backreferences and, in most such engines, lookarounds are not
supported. The other is to keep backtracking but remember which
(state, position) pairs have already failed, which bounds the work at
pattern x text at the cost of memory. A third, pragmatic route is a timeout
or step limit, which Python's `re` does not offer. A tool like this one is the
fallback when you cannot change the engine.
