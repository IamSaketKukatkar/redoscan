# Changelog

## 0.1.0 - 2026-12-24

First release.

- A regex parser written from scratch for Python's `re` syntax: groups (capturing,
  named, non-capturing, atomic), alternation, greedy / lazy / possessive
  quantifiers, character classes, anchors, lookarounds, backreferences,
  conditionals, inline and scoped flags, VERBOSE mode, str and bytes patterns.
- Thompson construction to an epsilon-NFA, and ambiguity analysis on product
  automata: exponential ambiguity (rule RDS001), polynomial ambiguity (RDS002)
  and the quadratic rescan of an unanchored search (RDS003).
- Attack-string synthesis (prefix + pump * n + suffix) and dynamic
  confirmation: the real `re` engine is timed on growing inputs in a child
  process with a hard timeout, and the growth curve is fitted. Only confirmed
  findings are errors or warnings.
- A linear-time matcher (Thompson simulation in the form of Pike's VM) with
  capture groups, used as an oracle for attack strings and by `redoscan compare`.
- Source scanning with `ast`: `re.compile/search/match/fullmatch/sub/subn/split/
  findall/finditer`, `regex=` / `regexp=` / `pattern=` keyword arguments, simple
  constants, `+` and `%` on constants, flags. Safe file walking.
- Commands: `scan`, `check`, `explain`, `compare`. Outputs: terminal text, JSON,
  SARIF 2.1.0 and a self-contained HTML report with a strict
  Content-Security-Policy. Inline suppression with `# redoscan: ignore[RULE]`.
- Exit codes 0 / 1 / 2 / 130.
- Benchmarks: a labelled corpus of 85 public regexes, a scan of the standard
  library and the 100 most-downloaded PyPI packages, a differential test of the
  linear matcher against `re`, and a throughput measurement.
