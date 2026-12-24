import json
import os

import pytest

from redoscan import __version__, cli

VULN = 'import re\nX = re.compile(r"^(a+)+$")\n'
QUAD = 'import re\nX = re.sub(r"\\s+$", "", text)\n'
FAST = ["--timeout", "2", "--max-length", "20000"]


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.fixture
def project(tmp_path):
    (tmp_path / "vuln.py").write_text(VULN, encoding="utf-8")
    return tmp_path


def test_version_and_help(capsys):
    code, out, _ = run(capsys, "--version")
    assert code == 0 and out.strip() == f"redoscan {__version__}"
    code, out, err = run(capsys)
    assert code == 2 and "usage: redoscan" in err
    code, out, _ = run(capsys, "scan", "--help")
    assert code == 0 and "--sarif" in out


def test_scan_exit_code_one_when_a_finding_is_confirmed(capsys, project):
    code, out, err = run(capsys, "scan", str(project), *FAST)
    assert code == 1
    assert "RDS001" in out and "Summary: 1 exponential" in out
    assert err == ""


def test_scan_exit_code_zero_when_clean_or_static_only(capsys, project, tmp_path):
    code, out, _ = run(capsys, "scan", str(project), "--no-confirm")
    assert code == 0 and "static only" in out
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "ok.py").write_text('import re\nre.compile(r"^\\d+$")\n', encoding="utf-8")
    code, out, _ = run(capsys, "scan", str(clean))
    assert code == 0 and "Summary: 0 exponential, 0 polynomial" in out


class FakeSandbox:
    """Made-up timings on an exact curve: quadratic for the trim regex, exponential otherwise."""

    def __init__(self, step_timeout=3.0, **_):
        self.step_timeout = step_timeout

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def run(self, job):
        from redoscan.sandbox import Measurement

        m = Measurement()
        fixed = len(job["prefix"]) + len(job["suffix"])
        for n in job["counts"]:
            length = fixed + n * len(job["pump"])
            t = 4e-9 * length * length if "s+$" in job["pattern"] else 1e-7 * 2.0 ** min(n, 60)
            m.points.append((n, length, t, False))
            if t > job["stop_after"]:
                break
        return m


def test_fail_on_levels(capsys, tmp_path, project, monkeypatch):
    monkeypatch.setattr(cli.scanner, "Sandbox", FakeSandbox)
    (tmp_path / "q").mkdir()
    (tmp_path / "q" / "quad.py").write_text(QUAD, encoding="utf-8")
    quad = str(tmp_path / "q")
    code, out, _ = run(capsys, "scan", quad)
    assert code == 0 and "WARNING (1)" in out  # a warning does not fail the build by default
    assert run(capsys, "scan", quad, "--fail-on", "any")[0] == 1
    assert run(capsys, "scan", quad, "--fail-on", "exponential")[0] == 0
    vuln = str(project / "vuln.py")
    assert run(capsys, "scan", vuln)[0] == 1
    assert run(capsys, "scan", vuln, "--fail-on", "never")[0] == 0
    assert run(capsys, "scan", vuln, "--fail-on", "exponential")[0] == 1


def test_missing_path_is_a_one_line_usage_error(capsys, tmp_path):
    code, out, err = run(capsys, "scan", str(tmp_path / "missing"))
    assert code == 2 and out == ""
    assert err.startswith("redoscan: error: path does not exist") and err.count("\n") == 1
    assert "Traceback" not in err


@pytest.mark.parametrize(
    "argv",
    [
        ["scan", ".", "--timeout", "0"],
        ["scan", ".", "--timeout", "-3"],
        ["scan", ".", "--timeout", "nan"],
        ["scan", ".", "--timeout", "abc"],
        ["scan", ".", "--max-length", "0"],
        ["scan", ".", "--max-length", "10"],
        ["scan", ".", "--max-length", "99999999999"],
        ["scan", ".", "--jobs", "0"],
        ["scan", ".", "--jobs", "1000"],
        ["scan", ".", "--max-file-size", "0"],
        ["scan", ".", "--fail-on", "sometimes"],
        ["scan", ".", "--format", "xml"],
        ["scan"],
        ["check"],
        ["check", "a", "--flags", "q"],
        ["check", "a", "--mode", "findall"],
        ["nosuchcommand"],
    ],
)
def test_invalid_command_line_values_exit_two(capsys, argv):
    code, _, err = run(capsys, *argv)
    assert code == 2 and "Traceback" not in err and err.strip()


def test_report_files_are_written(capsys, project, tmp_path):
    js, sf, ht = tmp_path / "o.json", tmp_path / "o.sarif", tmp_path / "o.html"
    code, _, _ = run(
        capsys, "scan", str(project), "--no-confirm", "--json", str(js), "--sarif", str(sf), "--html", str(ht)
    )
    assert code == 0
    assert json.loads(js.read_text(encoding="utf-8"))["summary"]["flagged"] == 1
    assert json.loads(sf.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert ht.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert not [p for p in os.listdir(tmp_path) if p.endswith(".tmp")]  # no temp files left behind


def test_dash_writes_one_report_to_stdout(capsys, project):
    code, out, _ = run(capsys, "scan", str(project), "--no-confirm", "--sarif", "-")
    assert code == 0 and json.loads(out)["version"] == "2.1.0"
    code, out, err = run(capsys, "scan", str(project), "--no-confirm", "--sarif", "-", "--json", "-")
    assert code == 2 and "only one of" in err


def test_unwritable_output_is_a_usage_error(capsys, project, tmp_path):
    code, _, err = run(
        capsys, "scan", str(project), "--no-confirm", "--json", str(tmp_path / "nodir" / "x.json")
    )
    assert code == 2 and "cannot write" in err
    code, _, err = run(capsys, "scan", str(project), "--no-confirm", "--html", str(tmp_path))
    assert code == 2 and "it is a folder" in err


def test_json_format_and_quiet(capsys, project):
    code, out, _ = run(capsys, "scan", str(project), "--no-confirm", "--format", "json")
    assert code == 0 and json.loads(out)["findings"][0]["rule"] == "RDS001"
    code, out, _ = run(capsys, "scan", str(project), "--no-confirm", "--quiet")
    assert len(out.strip().splitlines()) == 2


def test_check_command(capsys):
    code, out, _ = run(capsys, "check", "^(a+)+$", "--mode", "match", *FAST)
    assert code == 1 and "VULNERABLE (exponential, confirmed)" in out
    code, out, _ = run(capsys, "check", "^[a-z]+$", "--mode", "match")
    assert code == 0 and "SAFE" in out
    code, out, _ = run(capsys, "check", "(a+)+$", "--no-confirm", "--json")
    assert code == 0 and json.loads(out)["status"] == "unconfirmed"
    code, out, _ = run(capsys, "check", "(")
    assert code == 2 and "SKIPPED" in out


def test_check_flags_and_bytes(capsys):
    code, out, _ = run(capsys, "check", r"\d+ \d+$", "--flags", "x", "--mode", "match", "--no-confirm")
    assert "VERBOSE" in out and "NOT CONFIRMED" in out
    code, out, _ = run(capsys, "check", r"(\w+)+$", "--bytes", "--no-confirm")
    assert "b'" in out
    code, _, err = run(capsys, "check", "\U0001f600+", "--bytes", "--no-confirm")
    assert code == 2 and "U+00FF" in err


def test_explain_shows_both_paths(capsys):
    code, out, _ = run(capsys, "explain", "^(a|aa)+$", "--mode", "match", "--no-confirm", "--nfa")
    assert code == 0
    assert "witness 1: exponential ambiguity" in out
    assert "way 1:" in out and "way 2:" in out and "'a' at offset 2" in out
    assert "NFA states:" in out and "split" in out
    code, out, _ = run(capsys, "explain", r"\d+\d+$", "--mode", "match", "--no-confirm")
    assert "second loop:" in out and "cross to the second" in out
    code, out, _ = run(capsys, "explain", "abc", "--no-confirm")
    assert code == 0 and "no ambiguity possible" in out
    code, out, _ = run(capsys, "explain", r"\s+$", "--no-confirm")
    assert "<search restart: skip one character>" in out


def test_compare_races_the_two_engines(capsys):
    code, out, _ = run(capsys, "compare", "^(a+)+$", "--mode", "match", *FAST)
    assert code == 0
    assert "re (backtracking)" in out and "redoscan linear matcher" in out
    assert len([line for line in out.splitlines() if line.strip()[:1].isdigit()]) >= 4
    code, out, _ = run(capsys, "compare", "abc")
    assert code == 0 and "nothing to compare" in out
    code, _, err = run(capsys, "compare", "a+", "--no-confirm")
    assert code == 2 and "remove --no-confirm" in err


def test_keyboard_interrupt_exits_130(capsys, project, monkeypatch):
    def boom(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli.scanner, "scan_paths", boom)
    code, _, err = run(capsys, "scan", str(project))
    assert code == 130 and "interrupted" in err


def test_output_survives_a_console_that_cannot_print_the_pattern(capsys):
    code, out, _ = run(capsys, "check", "(\U0001f600+)+$", "--no-confirm")
    assert code == 0 and "pattern:" in out
