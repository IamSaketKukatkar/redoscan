"""Command line interface.

Exit codes: 0 nothing confirmed at the ``--fail-on`` level, 1 at least one
confirmed finding at that level, 2 usage or input error, 130 interrupted.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
import tempfile

from redoscan import __version__, confirm, engine, explain, scanner
from redoscan.reports import html as html_report
from redoscan.reports import json_out, sarif, text
from redoscan.sandbox import Sandbox

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_INTERRUPTED = 0, 1, 2, 130
FAIL_LEVELS = ("exponential", "polynomial", "any", "never")
_FLAG_BITS = {"i": 2, "m": 8, "s": 16, "x": 64, "a": 256}


class UsageError(Exception):
    """A bad command line value; printed as one line, exit code 2."""


def _positive_int(name: str, low: int, high: int):
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{name} must be a whole number, got {value!r}") from None
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"{name} must be between {low} and {high}, got {number}")
        return number

    return parse


def _positive_float(name: str, low: float, high: float):
    def parse(value: str) -> float:
        try:
            number = float(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{name} must be a number, got {value!r}") from None
        if not (low <= number <= high):  # also rejects NaN
            raise argparse.ArgumentTypeError(f"{name} must be between {low:g} and {high:g}, got {value}")
        return number

    return parse


def _flags(value: str) -> int:
    bits = 0
    for letter in value.lower():
        if letter not in _FLAG_BITS:
            raise argparse.ArgumentTypeError(f"unknown flag letter {letter!r}; use letters from 'imsxa'")
        bits |= _FLAG_BITS[letter]
    return bits


def _add_measure_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--no-confirm", action="store_true", help="static analysis only; do not run the regex")
    p.add_argument(
        "--timeout",
        type=_positive_float("--timeout", 0.5, 120),
        default=3.0,
        metavar="SECONDS",
        help="kill a single match after this many seconds (default 3)",
    )
    p.add_argument(
        "--max-length",
        type=_positive_int("--max-length", 64, 1_000_000),
        default=30_000,
        metavar="CHARS",
        help="longest attack string to try (default 30000)",
    )


def _add_pattern_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("pattern", help="the regular expression")
    p.add_argument(
        "--flags",
        type=_flags,
        default=0,
        metavar="LETTERS",
        help="re flags as letters, e.g. 'im' (i m s x a)",
    )
    p.add_argument(
        "--mode", choices=engine.MODES, default="search", help="how the regex is used (default search)"
    )
    p.add_argument("--bytes", action="store_true", help="treat the pattern as a bytes pattern")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redoscan",
        description="Find regular expressions that can be made to backtrack catastrophically (ReDoS), "
        "and prove each finding with a measured attack string.",
    )
    parser.add_argument("--version", action="version", version=f"redoscan {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = sub.add_parser("scan", help="scan Python files or folders")
    scan.add_argument("paths", nargs="+", metavar="PATH", help="files or folders to scan")
    scan.add_argument(
        "--format", choices=("text", "json"), default="text", help="what to print (default text)"
    )
    scan.add_argument("--json", metavar="FILE", help="also write JSON to FILE ('-' for stdout)")
    scan.add_argument("--sarif", metavar="FILE", help="also write SARIF 2.1.0 to FILE ('-' for stdout)")
    scan.add_argument("--html", metavar="FILE", help="also write an HTML report to FILE ('-' for stdout)")
    scan.add_argument(
        "--fail-on",
        choices=FAIL_LEVELS,
        default="polynomial",
        help="exit 1 when a confirmed finding of this kind or worse exists (default polynomial; 'any' includes quadratic-search warnings)",
    )
    scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip files or folders matching this pattern (repeatable)",
    )
    scan.add_argument(
        "--max-file-size",
        type=_positive_int("--max-file-size", 1, 1 << 30),
        default=scanner.DEFAULT_MAX_FILE_BYTES,
        metavar="BYTES",
        help="skip files larger than this (default 2097152)",
    )
    scan.add_argument(
        "--jobs",
        type=_positive_int("--jobs", 1, 64),
        default=max(1, min(4, (os.cpu_count() or 2) // 2)),
        metavar="N",
        help="measurement processes to run in parallel",
    )
    scan.add_argument(
        "--show-unconfirmed", action="store_true", help="also list findings that could not be confirmed"
    )
    scan.add_argument("--quiet", action="store_true", help="print only the summary line")
    _add_measure_options(scan)

    check = sub.add_parser("check", help="check one regular expression")
    _add_pattern_options(check)
    check.add_argument("--json", action="store_true", help="print JSON")
    check.add_argument(
        "--fail-on",
        choices=FAIL_LEVELS,
        default="any",
        help="exit 1 when a confirmed finding of this kind or worse exists (default any)",
    )
    _add_measure_options(check)

    exp = sub.add_parser("explain", help="show the ambiguous path in the NFA of one regular expression")
    _add_pattern_options(exp)
    exp.add_argument("--nfa", action="store_true", help="also list the NFA states")
    _add_measure_options(exp)

    cmp_ = sub.add_parser(
        "compare", help="race re against the built-in linear-time matcher on the attack string"
    )
    _add_pattern_options(cmp_)
    _add_measure_options(cmp_)
    return parser


def _write(path: str, content: str) -> None:
    """Write a report atomically; '-' prints to stdout."""
    if path == "-":
        sys.stdout.write(content)
        return
    folder = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(folder):
        raise UsageError(f"cannot write {path}: folder {folder} does not exist")
    if os.path.isdir(path):
        raise UsageError(f"cannot write {path}: it is a folder")
    try:
        fd, tmp = tempfile.mkstemp(prefix=".redoscan-", suffix=".tmp", dir=folder)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    except OSError as exc:
        raise UsageError(f"cannot write {path}: {exc.strerror or exc}") from None


def _settings(args: argparse.Namespace) -> confirm.Settings:
    return confirm.Settings(max_length=args.max_length, step_timeout=args.timeout)


def _fails(result: engine.RegexResult, fail_on: str) -> bool:
    if fail_on == "never" or not result.confirmed:
        return False
    if fail_on == "exponential":
        return result.rule == "RDS001"
    if fail_on == "polynomial":
        return result.rule in ("RDS001", "RDS002")
    return True


def _pattern(args: argparse.Namespace) -> str | bytes:
    if not args.bytes:
        return args.pattern
    try:
        return args.pattern.encode("latin-1")
    except UnicodeEncodeError:
        raise UsageError("--bytes patterns may only contain characters up to U+00FF") from None


def cmd_scan(args: argparse.Namespace) -> int:
    outputs = [args.json, args.sarif, args.html]
    if sum(1 for o in outputs if o == "-") > 1:
        raise UsageError("only one of --json, --sarif and --html can be written to stdout ('-')")
    to_stdout = any(o == "-" for o in outputs)

    def progress(done: int, total: int) -> None:
        if sys.stderr.isatty() and not args.quiet:
            sys.stderr.write(f"\rconfirming {done}/{total} ")
            if done == total:
                sys.stderr.write("\r" + " " * 40 + "\r")
            sys.stderr.flush()

    try:
        report = scanner.scan_paths(
            args.paths,
            excludes=args.exclude,
            max_file_bytes=args.max_file_size,
            settings=_settings(args),
            jobs=args.jobs,
            dynamic=not args.no_confirm,
            progress=progress,
        )
    except scanner.ScanError as exc:
        raise UsageError(str(exc)) from None
    if args.json:
        _write(args.json, json_out.render_scan(report))
    if args.sarif:
        _write(args.sarif, sarif.render(report))
    if args.html:
        _write(args.html, html_report.render(report))
    if not to_stdout:
        if args.format == "json":
            sys.stdout.write(json_out.render_scan(report))
        else:
            rendered = text.render_scan(report, show_unconfirmed=args.show_unconfirmed)
            if args.quiet:
                lines = rendered.splitlines()
                rendered = (
                    "\n".join(line for line in lines if line.startswith(("redoscan ", "Summary:"))) + "\n"
                )
            sys.stdout.write(rendered)
    failed = any(_fails(f.result, args.fail_on) for f in report.active())
    return EXIT_FINDINGS if failed else EXIT_OK


def _checked(args: argparse.Namespace) -> engine.RegexResult:
    return engine.check(
        _pattern(args), args.flags, args.mode, settings=_settings(args), dynamic=not args.no_confirm
    )


def cmd_check(args: argparse.Namespace) -> int:
    result = _checked(args)
    sys.stdout.write(json_out.render_check(result) if args.json else text.render_check(result))
    if result.status == "skipped":
        return EXIT_USAGE
    return EXIT_FINDINGS if _fails(result, args.fail_on) else EXIT_OK


def cmd_explain(args: argparse.Namespace) -> int:
    result = _checked(args)
    sys.stdout.write(explain.render_explain(result, show_nfa=args.nfa))
    return EXIT_USAGE if result.status == "skipped" else EXIT_OK


def cmd_compare(args: argparse.Namespace) -> int:
    if args.no_confirm:
        raise UsageError("compare needs to run the regex; remove --no-confirm")
    result = _checked(args)
    if result.status == "skipped":
        sys.stdout.write(text.render_check(result))
        return EXIT_USAGE
    rendered, _ = explain.compare(result, timeout=args.timeout)
    sys.stdout.write(rendered)
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        # Patterns can contain any character; never crash on a console that cannot show one.
        with contextlib.suppress(AttributeError, ValueError, OSError):
            stream.reconfigure(errors="backslashreplace")
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    if args.command is None:
        parser.print_help(sys.stderr)
        return EXIT_USAGE
    handler = {"scan": cmd_scan, "check": cmd_check, "explain": cmd_explain, "compare": cmd_compare}[
        args.command
    ]
    try:
        return handler(args)
    except UsageError as exc:
        print(f"redoscan: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("redoscan: interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        with contextlib.suppress(OSError):
            sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115 - keep interpreter shutdown quiet
        return EXIT_OK


# Kept importable for tests that want a sandbox with the CLI defaults.
__all__ = ["Sandbox", "build_parser", "main"]
