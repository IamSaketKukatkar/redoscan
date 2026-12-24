# redoscan

**Find regular expressions in Python code that an attacker can use to freeze
your program (ReDoS), and prove every finding with a working attack string
that was timed against the real `re` engine.**

![CI](https://github.com/IamSaketKukatkar/redoscan/actions/workflows/ci.yml/badge.svg)

redoscan reads your Python files, pulls out every regular expression it can
see, and checks each one in two steps. First it builds the regex's state
machine and searches it for *ambiguity*: text that can be matched in many
different ways. Then, for every suspect, it writes a concrete input and runs
Python's own `re` on it in a child process, with growing input sizes and a
hard timeout. A regex is only reported as an error when the measured time
really grows exponentially or polynomially.

It has **no runtime dependencies**. The regex parser, the NFA construction,
the ambiguity analysis and a small linear-time matcher are all written from
scratch in about 4,500 lines of standard-library Python.

## Why this exists

Python's `re` is a backtracking engine. For some patterns the number of ways
to match a piece of text explodes, and when the overall match fails the
engine tries all of them. A 30-character input can then take seconds, and a
40-character one can take longer than you are willing to wait. If the input
comes from a user, that is a denial-of-service bug.

This has taken down real services (each sentence below says only what the
linked page says; all pages were opened on 2026-12-24):

- **Cloudflare, 2 July 2019.** A new firewall rule contained a regex whose
  critical part was `.*(?:.*=.*)`. It used up the CPU on every core that
  handled HTTP traffic worldwide, and the post says the service was down for
  27 minutes.
  [Details of the Cloudflare outage on July 2, 2019](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/)
- **Stack Overflow, 20 July 2016.** The regex `^[\s\u200c]+|[\s\u200c]+$`,
  meant to trim whitespace, met a post with about 20,000 consecutive
  whitespace characters. The post-mortem calls the cost O(n^2), "not classic
  catastrophic backtracking".
  [Outage Postmortem - July 20, 2016](https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016)
- **The Python standard library itself.** A study of the npm and PyPI
  ecosystems found three super-linear regexes in Python core (in `poplib`,
  `difflib` and `fpformat`), published as CVE-2018-1060 and CVE-2018-1061. The
  same study found 704 super-linear regexes in 72,750 PyPI modules.
  [Davis et al., ESEC/FSE 2018](https://davisjam.github.io/files/publications/DavisCoghlanServantLee-EcosystemREDOS-ESECFSE18.pdf)

The usual linter rule, "a quantifier inside a quantifier is dangerous", is
not good enough. The same study reports that 94% of the npm regexes with
nested quantifiers are in fact linear-time, and many slow regexes (such as
`\d+\d+$` or the Cloudflare one) have no nested quantifier at all. redoscan
checks the actual property, ambiguity of the automaton, and then measures.

## Quick start

```bash
git clone https://github.com/IamSaketKukatkar/redoscan
cd redoscan
python -m venv .venv
.venv/bin/pip install -e .          # Windows: .venv\Scripts\pip install -e .

redoscan scan path/to/your/project   # scan files or folders
redoscan check '^(a+)+$'             # check one regex
redoscan explain '^(a|aa)+$'         # show the two paths that cause the problem
redoscan compare '^(a+)+$'           # race re against a linear-time matcher
```

Useful options for `scan`:

| option | what it does |
| --- | --- |
| `--json FILE`, `--sarif FILE`, `--html FILE` | also write a report (`-` means stdout) |
| `--fail-on exponential\|polynomial\|any\|never` | what makes the exit code 1 (default `polynomial`) |
| `--no-confirm` | static analysis only; nothing is executed, nothing is an error |
| `--timeout SECONDS` | kill one match after this long (default 3) |
| `--max-length CHARS` | longest attack string to try (default 30000) |
| `--exclude GLOB` | skip files or folders (repeatable) |
| `--show-unconfirmed` | also list suspects that could not be proven |

To silence one finding, put a comment on the line of the call (or on its
last line):

```python
re.match(r"^(\w+\s?)*$", text)  # redoscan: ignore[RDS001]
```

In CI:

```yaml
- run: pip install git+https://github.com/IamSaketKukatkar/redoscan
- run: redoscan scan src --sarif redoscan.sarif
```

## A real example run

`examples/demo/webapp.py` is a small file whose regexes are all quoted from
public incident reports: the OWASP ReDoS page, the Stack Overflow and
Cloudflare post-mortems, and CPython's CVE-2018-1060 (before and after the
fix). This is the unedited output of `redoscan scan examples/demo
--show-unconfirmed` on 2026-12-24 (Python 3.12.16, macOS on Apple silicon):

```text
redoscan 0.1.0: 1 file(s), 8 regex use(s), 8 distinct (3.32 s)

ERROR (4)
  examples/demo/webapp.py:12:9  RDS001 exponential-backtracking  [re.compile]
      pattern: '^([a-zA-Z0-9])(([\\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1...
      exponential backtracking confirmed: a 23-character input took 0.33 s; time multiplies by about 2.01 for every extra repetition of the pump
      attack:  'aa' + 'a' * n + ' '
      measured: 23 characters -> 0.330 s (x2.01 per repetition)
  examples/demo/webapp.py:26:18  RDS002 polynomial-backtracking  [re.compile]
      pattern: b'\\+OK.*(<[^>]+>)'
      polynomial backtracking confirmed: a 25647-character input took 0.20 s; measured degree 2.0
      attack:  '+OKa' + '<a' * n + '!'
      measured: 25647 characters -> 0.202 s (degree 2.0)
  examples/demo/webapp.py:39:12  RDS001 exponential-backtracking  [re.match]
      pattern: '^(([a-z])+.)+[A-Z]([a-z])+$'
      exponential backtracking confirmed: a 32-character input took 0.29 s; time multiplies by about 2.64 for every extra repetition of the pump
      attack:  'a' + 'aa' * n + '\n'
      measured: 32 characters -> 0.289 s (x2.64 per repetition)
  examples/demo/webapp.py:47:12  RDS002 polynomial-backtracking  [re.search]
      pattern: '.*.*=.*'
      polynomial backtracking confirmed: a 1105-character input took 0.30 s; measured degree 3.0
      attack:  'a' + 'a' * n + '\n'
      measured: 1105 characters -> 0.303 s (degree 3.0)

WARNING (2)
  examples/demo/webapp.py:29:24  RDS003 quadratic-search  [re.compile]
      pattern: b'\\+OK.[^<]*(<.*>)'
      quadratic rescan in unanchored search confirmed: a 16811-character input took 0.26 s; measured degree 2.0
      attack:  '' + '+OKaa' * n + '!'
      measured: 16811 characters -> 0.262 s (degree 2.0)
  examples/demo/webapp.py:43:12  RDS003 quadratic-search  [re.sub]
      pattern: '^[\\s\\u200c]+|[\\s\\u200c]+$'
      quadratic rescan in unanchored search confirmed: a 8208-character input took 0.32 s; measured degree 2.0
      attack:  'a' + ' ' * n + 'a'
      measured: 8208 characters -> 0.321 s (degree 2.0)

Summary: 2 exponential, 2 polynomial, 2 quadratic-search, 0 not confirmed, 1 suppressed
  note: 1 regex call(s) with a non-literal pattern were not analysed
```

The exit code was 1. The same run also wrote
[`examples/out/demo.json`](examples/out/demo.json),
[`examples/out/demo.sarif`](examples/out/demo.sarif) and
[`examples/out/demo.html`](examples/out/demo.html). The SARIF file was
checked against the official SARIF 2.1.0 JSON schema (0 errors).

Three things to notice:

- Every finding comes with the input that proves it. `'a' + 'aa' * n + '\n'`
  means: the letter a, then n copies of `aa`, then a newline. You can paste
  that into a Python prompt and watch it hang.
- The Stack Overflow regex is reported as a **warning** (RDS003), not an
  error. It is quadratic only because `re.sub` retries from every position,
  exactly as their post-mortem describes.
- CPython's fixed APOP regex still gets a warning. redoscan cannot see that
  the compiled pattern is later used with `.match()`, so it assumes the worst
  case, `.search()`. See [Limitations](#limitations).

### Checking and explaining one regex

```text
$ redoscan check '^(([a-z])+.)+[A-Z]([a-z])+$' --mode match
pattern: '^(([a-z])+.)+[A-Z]([a-z])+$'
mode:    match   flags: none
result:  VULNERABLE (exponential, confirmed)  [RDS001]
         exponential backtracking confirmed: a 32-character input took 0.29 s; time multiplies by about 2.56 for every extra repetition of the pump
  attack:  'a' + 'aa' * n + '\n'
  measured: 32 characters -> 0.287 s (x2.56 per repetition)
```

```text
$ redoscan explain '^(([a-z])+.)+[A-Z]([a-z])+$' --mode match --no-confirm
pattern: '^(([a-z])+.)+[A-Z]([a-z])+$'
mode:    match   flags: none
NFA:     18 states, 4 of them consume a character; 49 product states explored

witness 1: exponential ambiguity (two different loops read the same text)
  loop state:  '[a-z]' at offset 3
  the text 'aa' can be read in two different ways, both starting and ending in that state:
    way 1: '[a-z]' at offset 3 -> '[a-z]' at offset 3
    way 2: '.' at offset 10 -> '[a-z]' at offset 3
  so n copies of that text can be read in at least 2**n ways
  reach it with prefix 'a', then repeat 'aa'

attack strings to try (most promising first):
  'a' + 'aa' * n + '\n'
  'a' + 'aa' * n + '0'
```

### The same input without backtracking

`redoscan compare` runs the attack string through Python's `re` and through
the linear-time matcher in `redoscan/pike.py`, a from-scratch Thompson/Pike
simulation of the kind RE2 uses. Run on 2026-12-24:

```text
$ redoscan compare '^(([a-z])+.)+[A-Z]([a-z])+$' --mode match
pattern: '^(([a-z])+.)+[A-Z]([a-z])+$'   mode: match
input:   'a' + 'aa' * n + '\n'

      n   length    re (backtracking)    redoscan linear matcher   NFA steps
      9       20               1.0 ms                     225 us         229
     11       24               5.9 ms                     132 us         277
     13       28              40.0 ms                     136 us         325
     15       32             287.1 ms                     155 us         373
     17       36               1.96 s                     174 us         421
     19       40       > 3 s (killed)                     190 us         469
```

Every four extra characters multiply the time `re` needs by about seven. The
linear matcher's time grows in step with the "NFA steps" column, which grows
by a fixed amount per character. It is written in pure Python, so for
ordinary inputs it is slower than `re`; the point is the shape of the curve.
The Cloudflare regex shows the polynomial case:

```text
$ redoscan compare '.*.*=.*'
pattern: '.*.*=.*'   mode: search
input:   'a' + 'a' * n + '\n'

      n   length    re (backtracking)    redoscan linear matcher   NFA steps
     68       70               104 us                     356 us         915
    137      139               661 us                     708 us        1812
    275      277               4.8 ms                     1.5 ms        3606
    551      553              36.2 ms                     2.5 ms        7194
   1103     1105             303.0 ms                     5.0 ms       14370
   2206     2208               2.22 s                     9.9 ms       28709
```

## Headline results

All numbers below are from runs on 2026-12-24 with Python 3.12.16 on an Apple M5
laptop (macOS 26.6, 10 cores, 16 GB). The machine was busy with other work
during the runs (load average above 30), so absolute times are pessimistic;
the measurements use CPU time for that reason. Result files are in
[`benchmarks/results/`](benchmarks/results/).

### 1. Accuracy on 85 labelled regexes from public sources

`benchmarks/corpus.json` holds 85 regexes with their source URLs: 37 that a
CVE or advisory names as vulnerable, 28 maintainers' fixes for those, 7 from
the OWASP ReDoS page, 5 from the Cloudflare and Stack Overflow post-mortems,
and 8 examples from the papers cited below. The labels (54 vulnerable, 31
safe) come from the sources, not from this tool. Each regex is checked in the
mode its source code uses (`search`, `match` or `fullmatch`).

| | vulnerable (54) | safe (31) | recall | precision |
| --- | --- | --- | --- | --- |
| flagged by the static analysis alone | 53 | 14 | 0.98 | 0.79 |
| **confirmed by measurement** (what the tool reports) | **51** | **10** | **0.94** | **0.84** |
| confirmed at error level (RDS001/RDS002 only) | 44 | 8 | 0.81 | 0.85 |

The static analysis alone flags 14 safe regexes; timing removes 4 of them.
That is the reason for the dynamic step.

**The 3 misses** (vulnerable by label, not confirmed):

- `(\w|\d)+` from Davis et al. The static analysis flags it. CPython's regex
  compiler merges single-character alternatives into one character set, so in
  Python it really is fast (1.2 ms for 25,000 characters). It is exponential
  in engines that do not do this. Arguably a correct answer for Python, but it
  counts as a miss against the label.
- `(\d+) ([^=]+)=` from CVE-2024-6232 (tarfile). The regex is not ambiguous;
  the slowness came from the calling code applying it in a loop over the
  buffer. redoscan analyses one match call, so it cannot see this.
- A Pillow PDF-comment regex from the 8.1.0 release (CVE-2021-25292). The
  advisory does not name the regex; the label was assigned because the fix
  changed a fragment it embeds. It is flagged statically, but it can match the
  empty string, so no input makes it fail and nothing slow was measured.

**The 10 "false positives"** (safe by label, slowdown measured) are not all
tool errors:

- 2 are paper examples, `.*|(a*)*` and `(\&d[0-9]{2}=.*?)+`, which Weideman
  et al. show to be linear when a prefix match is enough. The corpus runs
  paper examples as whole-input validators (`fullmatch`), and under
  `fullmatch` Python really does take exponential time on them (0.35 s for 23
  characters for the first). The label and the test mode disagree.
- 8 are maintainers' fixes for published CVEs on which redoscan still
  measured super-linear time (1 exponential, 5 polynomial, 2 quadratic
  search). Some are probably harmless where they are used (the fix may bound
  the input length elsewhere, or the pattern may be used with `match`), and
  some may be incomplete fixes. Their identities and attack strings are not
  in this repository; see [Responsible disclosure](#responsible-disclosure).

So against the labels as given: recall 0.94, precision 0.84. I have not
claimed more than that.

### 2. The standard library and the 100 most-downloaded PyPI packages

`benchmarks/fetch_pypi.py` downloaded the newest release of each of the 100
most-downloaded PyPI packages (list from
[hugovk/top-pypi-packages](https://github.com/hugovk/top-pypi-packages),
update of 2026-12-01; all 100 fetched on 2026-12-24, wheels preferred,
SHA-256 verified) into a scratch folder outside this repository.
`benchmarks/ecosystem.py` scanned them and the Python 3.12.16 standard library.
Test folders were excluded.

| | standard library | top 100 PyPI packages |
| --- | --- | --- |
| Python files scanned | 685 (11.4 MB) | 8,676 (95.3 MB) |
| regex uses found (literal patterns) | 317 | 1,899 |
| regex calls with a non-literal pattern (not analysed) | 62 | 430 |
| flagged by the static analysis | 120 | 856 |
| **confirmed exponential** (RDS001) | **0** | **6** |
| **confirmed polynomial** (RDS002) | **10** | **171** |
| confirmed quadratic search (RDS003, warning) | 41 | 307 |
| flagged but not confirmed | 69 | 372 |
| time: static analysis / measurement | 1.49 s / 39.6 s | 7.52 s / 365.0 s |

16 of the 100 packages contain at least one confirmed RDS001 or RDS002
regex. 358 files were skipped with the note "not valid Python"; 356 of them
are deliberately broken parser test inputs in the source distribution of the
ruff linter.

The slowest confirmed example in the PyPI set is exponential: a
27-character input took 0.56 s of CPU time, and each extra character
multiplies that by about 2.6. All confirmed exponential findings were re-timed
separately with a ten-line script that uses nothing but `re`, with the same
result.

**What these numbers do not say.** "Confirmed" means: this regex, given this
input, is slow. It does not mean the package is exploitable. Most of these
regexes parse configuration, build files, version strings or source code that
the developer controls, and many inputs are short. Whether attacker-controlled
text can reach a regex is a question about the program around it, which this
tool does not answer. The count of confirmed regexes is high because the
quadratic and cubic kinds are common, as the Davis study also found (about
three quarters of the super-linear regexes they measured were quadratic).

#### Responsible disclosure

This README names no package and prints no attack string for anything that is
not already a public CVE. The detailed findings from the scan above, and the
8 still-slow fixes from the corpus, are kept in a private file outside the
repository. New findings that look reachable from untrusted input would be
reported to the maintainers first, through their security contact, and only
described here after a fix is released.

### 3. Speed

`benchmarks/throughput.py` timed the static analysis (parse, NFA, ambiguity
search, attack synthesis) on every distinct regex literal in the standard
library and the 100 packages: **1,815 regexes in 2.61 s of CPU time, about
690 regexes per CPU-second**. The slowest single regex took 207 ms. The
measurement step is much slower by design: it runs suspects until they take a
quarter of a second, so its cost is roughly one to five seconds per suspect,
spread over four worker processes.

### 4. Is the linear matcher correct?

`benchmarks/differential.py` generated 20,000 random patterns (seed
20261224) and compared `search`, `match` and `fullmatch` spans against `re`
on random texts: **197,208 comparisons on 16,434 patterns, 0 mismatches**,
and no pattern that one side accepted and the other rejected. A further
3,566 generated patterns contain a loop whose body can match the empty
string, such as `(a?)*`. They are counted separately: 111 of their
42,792 comparisons differ, because a backtracking engine and an automaton
handle empty loop iterations differently. That is a known difference between
the two engine families, and it does not affect the analysis.

## How it works

```text
 Python file          one regex                                  verdict
 ───────────          ─────────                                  ───────
 source.py   ──▶  parser.py ──▶ nfa.py ──▶ ambiguity.py ──▶ attack.py ──▶ confirm.py
 (ast: find       (syntax       (Thompson   (product         (prefix +     (run re in a child
  re.* calls,      tree)         NFA)        automata:        pump*n +      process, fit the
  resolve                                    EDA / IDA)       suffix)       growth curve)
  constants)                                     │                │
                                                 └── pike.py ─────┘
                                                  (linear matcher used as an oracle)
```

1. **Find the regexes.** `source.py` parses each file with `ast` (the file
   is never imported or run). It recognises the `re` functions under any
   import alias and `regex=`-style keyword arguments, and resolves simple
   constants, `+`, `%` formatting and flags.
2. **Parse.** `parser.py` is a hand-written parser for Python's regex
   syntax. It does not use `re`'s private parser.
3. **Build the NFA.** `nfa.py` uses Thompson's construction: each character
   becomes a state, and loops and alternatives become branch instructions.
4. **Search for ambiguity.** `ambiguity.py` looks for two patterns in the
   NFA:
   - *Exponential (EDA)*: a state with two different loops that read the same
     text. Found by running two copies of the NFA side by side (the pair
     automaton) and asking whether they can split and rejoin on a cycle.
     Example: `(a+)+`, `(a|aa)+`.
   - *Polynomial (IDA)*: two loops in a row that can read the same text, with
     a path between them that also reads it. Found on triples of states.
     Example: `\d+\d+$`. For `re.search`, the engine's "try again from the
     next character" behaviour is modelled as one more loop in front, which is
     how `\s+$` shows up.
5. **Build attack strings.** From each witness: the text that reaches the
   loop, the text that goes round it, and a character that makes the match
   fail afterwards. The built-in linear matcher checks that the candidate does
   not simply match.
6. **Measure.** `sandbox.py` runs the real `re` engine in a child process
   started with `spawn`. Input sizes grow until a match takes a quarter of a
   second or the size limit is reached. A match that exceeds the timeout gets
   its process killed. `confirm.py` fits the slope of log(time) against
   log(length): steep means exponential, a slope around 2 or 3 is polynomial
   with that degree, flat means not confirmed.

The ambiguity definitions follow Weideman et al. (2016); the
prefix/pump/suffix attack shape and the idea of confirming dynamically follow
Wüstholz et al. (2017) and Davis et al. (2018). `docs/WALKTHROUGH.md`
explains every file.

## Design decisions and trade-offs

- **Static first, then measure.** The static step is cheap (about a
  millisecond per regex) and almost never misses, but it over-reports because
  it ignores the order in which the engine tries alternatives. Measuring is
  slow but cannot be argued with. Using both gives a tool whose errors are
  facts. The price: a true problem with a poor attack string is downgraded to
  "not confirmed" instead of being reported.
- **Only confirmed findings fail the build.** Unconfirmed suspects are
  hidden by default (`--show-unconfirmed` lists them). A security tool that
  cries wolf gets switched off.
- **Quadratic search is a warning.** `re.search(r"\s+$", text)` is quadratic,
  and it is in almost every codebase. It took Stack Overflow down, but with
  20,000 whitespace characters. Making it an error would bury the exponential
  findings, so it is a separate rule (RDS003) that fails the build only with
  `--fail-on any`.
- **A child process, not a thread or a signal.** `re` holds the interpreter
  for the whole match, so a thread cannot interrupt it, and `signal.alarm`
  does not exist on Windows. Killing a process works everywhere.
- **CPU time, not wall time.** Other programs on the machine make wall-clock
  timings useless for curve fitting. Where the CPU clock is too coarse
  (Windows), wall time is used and the thresholds still require a clear trend
  over many points.
- **Own parser instead of `sre_parse`.** The private parser changes between
  Python versions and already applies optimisations that hide the structure
  the analysis needs. The tests compare the two on valid and invalid patterns.
- **A work budget instead of a time limit for the analysis.** The product
  search is cut off after a fixed amount of work, so results do not depend on
  how fast the machine is.

## Exit codes

| code | meaning |
| --- | --- |
| 0 | no confirmed finding at or above the `--fail-on` level |
| 1 | at least one confirmed finding at or above that level |
| 2 | usage error: bad option value, missing path, invalid regex given to `check` |
| 130 | interrupted with Ctrl-C |

Errors are one plain line on stderr, never a traceback.

## Limitations

- **Only literal patterns.** A regex built at run time (from user input, a
  function call, `"|".join(...)`) is counted and reported as "not analysed".
  In the scan above that was 430 of the regex calls in the PyPI packages.
- **Compiled patterns are assumed to be used with `search`.** redoscan does
  not follow `X = re.compile(...)` to the later `X.match(...)`. This can turn
  a harmless pattern into an RDS003 warning.
- **It does not know where the input comes from.** There is no taint
  analysis. A confirmed finding in a regex that only ever sees a constant
  string is still reported.
- **One match call at a time.** Slowness caused by calling a fast regex in a
  loop (CVE-2024-6232) is invisible.
- **Approximations in the static analysis**, each shown as a note on the
  finding:
  - *Backreferences* make a pattern non-regular. `(a+)\1` is analysed as
    `(a+)(a+)`. The verdict still comes from timing the real engine, but
    ambiguity that exists only because of the backreference can be missed.
  - *Lookaheads* are analysed as if their body were an ordinary branch;
    *lookbehinds* are ignored.
  - *Atomic groups and possessive quantifiers* are analysed like normal ones,
    so they are flagged statically and then (correctly) not confirmed.
  - *Large counted repetitions* are shortened (`x{255}` is analysed as 40
    copies and a star), and very large patterns stop at a work budget.
- **Match priorities are ignored statically.** This is the "simple analysis"
  of Weideman et al., not their full analysis. It is why 14 of 31 safe corpus
  regexes are flagged before measurement.
- **Measurement is measurement.** A degree is reported as measured (1.97,
  2.9), a regex whose slow case needs more than 30,000 characters is not
  confirmed, and on a very noisy machine a borderline quadratic case can flip
  between RDS003 and "not confirmed" from run to run.
- **CPython's `re` only.** The third-party `regex` module, PyPy, and other
  languages have different engines and different optimisations.
- **The CI badge** will show a status once the repository is on GitHub; the
  workflow has not run there yet. All checks were run locally.

## Where this falls short of industrial tools

- CodeQL's ReDoS queries and Semgrep rules connect the regex to a source of
  untrusted data. redoscan does not, so it reports more and cannot rank by
  exploitability.
- Research tools such as RXXR2, Rexploiter and the Weideman analyser
  implement the priority-aware analysis; ReScue and similar tools search for
  attack strings with genetic algorithms and find cases a fixed recipe
  misses. redoscan's attack synthesis is a recipe with a handful of variants.
- The real fix is an engine that cannot backtrack. RE2, Go's `regexp` and
  Rust's `regex` guarantee linear time by construction, at the cost of
  dropping backreferences. `pike.py` demonstrates the idea in 200 lines but is
  a teaching implementation, not a replacement for `re`.
- It scans Python only.

## Sources

Every page below was opened and read on 2026-12-24. Where the usual address
did not load, that is stated.

- N. Weideman, B. van der Merwe, M. Berglund, B. Watson. *Analyzing Matching
  Time Behavior of Backtracking Regular Expression Matchers by Using
  Ambiguity of NFA.* CIAA 2016. Read from
  <https://cflmark.nms.kcl.ac.uk/hg/lexing/raw-file/tip/Literature/catastrophic-backtracking.pdf>.
  The publisher's page (<https://link.springer.com/chapter/10.1007/978-3-319-40946-7_27>)
  returned HTTP 503. The paper defines EDA and IDA and the "simple" and "full"
  analysis; it refers to Allauzen, Mohri and Rastogi (2008) for the decision
  procedures and does not spell out the product constructions, so the ones in
  `ambiguity.py` are my own implementation of the stated conditions.
- V. Wüstholz, O. Olivo, M. Heule, I. Dillig. *Static Detection of DoS
  Vulnerabilities in Programs that use Regular Expressions.* TACAS 2017,
  extended version: <https://arxiv.org/pdf/1701.04045>. Source of the pivot
  state conditions and of the prefix / core / suffix attack shape.
- J. Davis, C. Coghlan, F. Servant, D. Lee. *The Impact of Regular Expression
  Denial of Service (ReDoS) in Practice: An Empirical Study at the Ecosystem
  Scale.* ESEC/FSE 2018:
  <https://davisjam.github.io/files/publications/DavisCoghlanServantLee-EcosystemREDOS-ESECFSE18.pdf>
  (the address on the author's former university site returned 404).
- J. Graham-Cumming. *Details of the Cloudflare outage on July 2, 2019.*
  <https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/>
- Stack Exchange. *Outage Postmortem - July 20, 2016.*
  <https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016>
- OWASP. *Regular expression Denial of Service - ReDoS.*
  <https://community.owasp.org/attacks/Regular_expression_Denial_of_Service_-_ReDoS>
- R. Cox. *Regular Expression Matching Can Be Simple And Fast* (2007),
  <https://swtch.com/~rsc/regexp/regexp1.html>, and *Regular Expression
  Matching: the Virtual Machine Approach* (2009),
  <https://swtch.com/~rsc/regexp/regexp2.html>. Source of the Pike VM design.
- Python documentation, *re - Regular expression operations*:
  <https://docs.python.org/3/library/re.html>.
- The SARIF 2.1.0 JSON schema, from the `oasis-tcs/sarif-spec` repository on
  GitHub, used to validate the example SARIF output.

The URL of every corpus regex is in `benchmarks/corpus.json`. Some GitHub
`.patch` pages answered HTTP 429 while the corpus was collected; for those
entries the regex was taken from the tagged source file instead, and the
entry's URL says which.

## Project layout

```text
redoscan/
  charset.py      character sets as code-point ranges
  parser.py       regex parser for Python's re syntax
  nfa.py          Thompson construction (exact, and approximated for analysis)
  pike.py         linear-time matcher (Pike VM)
  ambiguity.py    EDA / IDA search on product automata
  attack.py       attack-string synthesis
  sandbox.py      child process with a hard timeout
  _worker.py      the code that runs inside the child
  confirm.py      growth-curve fitting and classification
  engine.py       one regex from pattern to verdict; rule definitions
  source.py       find regex literals in Python source with ast
  scanner.py      safe file walking, de-duplication, parallel confirmation
  explain.py      explain and compare commands
  cli.py          command line
  reports/        text, JSON, SARIF 2.1.0, HTML
benchmarks/
  corpus.json     85 labelled regexes with source URLs
  run_corpus.py   accuracy benchmark
  fetch_pypi.py   download the top packages (allowlisted hosts, hash-checked)
  ecosystem.py    scan the standard library and the downloaded packages
  differential.py linear matcher against re on random patterns
  throughput.py   regexes per second
  results/        output of the runs quoted above
examples/         demo input and its four reports
docs/WALKTHROUGH.md   every file explained, plus interview questions
tests/            310 tests
```

## Running tests

```bash
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/pytest -q
```

The tests do not use the network. Some of them start a child process and
time real regexes, so the suite takes up to a minute. CI runs it on
Linux, macOS and Windows with Python 3.11, 3.12 and 3.13.

## License

MIT. See [LICENSE](LICENSE).
