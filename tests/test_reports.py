import html
import json
import os

import pytest

from redoscan import engine, scanner
from redoscan.reports import html as html_report
from redoscan.reports import json_out, sarif, text

NASTY = "<script>alert(1)</script>\"'&"
# Windows does not allow < or > in a file name.
NASTY_NAME = "app &b.py" if os.name == "nt" else "app <b>.py"


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    root = tmp_path_factory.mktemp("proj")
    code = (
        "import re\n"
        'A = re.compile(r"^(a+)+$")\n'
        'B = re.compile(r"\\s+$")\n'
        f"C = re.compile({NASTY + '(x+)+$'!r})\n"
        'D = re.compile("(d+)+$")  # redoscan: ignore\n'
        'E = re.compile("^ok$")\n'
    )
    (root / NASTY_NAME).write_text(code, encoding="utf-8")
    return scanner.scan_paths([str(root)], dynamic=False)


@pytest.fixture(scope="module")
def measured(tmp_path_factory, sandbox, quick):
    root = tmp_path_factory.mktemp("measured")
    (root / "m.py").write_text('import re\nA = re.compile(r"^(a+)+$")\n', encoding="utf-8")
    return scanner.scan_paths([str(root)], settings=quick, jobs=1)


def test_text_report_lists_findings_and_summary(report, measured):
    out = text.render_scan(report)
    assert "static only" in out and "RDS001" in out and "1 suppressed" in out
    assert "Summary: 0 exponential" in out
    out = text.render_scan(measured)
    assert "ERROR (1)" in out and "RDS001 exponential-backtracking" in out
    assert "attack:" in out and "measured:" in out
    assert "Summary: 1 exponential, 0 polynomial, 0 quadratic-search, 0 not confirmed" in out


def test_text_hides_unconfirmed_unless_asked(tmp_path, sandbox, quick):
    (tmp_path / "u.py").write_text('import re\nre.match(r"(a+)+", "x")\n', encoding="utf-8")
    result = scanner.scan_paths([str(tmp_path)], settings=quick, jobs=1)
    assert "NOTE" not in text.render_scan(result)
    assert "use --show-unconfirmed" in text.render_scan(result)
    assert "NOTE (not confirmed) (1)" in text.render_scan(result, show_unconfirmed=True)


def test_json_report_is_valid_and_complete(report, measured):
    data = json.loads(json_out.render_scan(report))
    assert data["tool"] == "redoscan" and data["summary"]["regex_uses"] == 5
    assert data["summary"]["flagged"] == 3 and data["summary"]["suppressed"] == 1
    assert {f["rule"] for f in data["findings"]} == {"RDS001", "RDS003"}
    assert json_out.render_scan(report).isascii()
    found = json.loads(json_out.render_scan(measured))["findings"][0]
    assert found["status"] == "exponential" and found["attack"]["pump"] == "a"
    assert found["measured"]["points"] and found["measured"]["slowest_seconds"] > 0


def test_sarif_structure(report, measured):
    doc = json.loads(sarif.render(report))
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["RDS001", "RDS002", "RDS003"]
    assert len(run["results"]) == 4
    for result in run["results"]:
        assert result["level"] in ("error", "warning", "note")
        location = result["locations"][0]["physicalLocation"]
        assert "\\" not in location["artifactLocation"]["uri"]
        assert (
            " " not in location["artifactLocation"]["uri"] and "<" not in location["artifactLocation"]["uri"]
        )
        assert location["region"]["startLine"] >= 1 and location["region"]["startColumn"] >= 1
        assert len(result["partialFingerprints"]["redoscanPattern/v1"]) == 32
    assert sum(1 for r in run["results"] if "suppressions" in r) == 1
    result = json.loads(sarif.render(measured))["runs"][0]["results"][0]
    assert result["level"] == "error" and result["properties"]["confirmed"] is True
    assert "Attack string" in result["message"]["text"]


def test_html_is_escaped_and_locked_down(report):
    page = html_report.render(report)
    assert NASTY not in page and "<script" not in page.lower()
    assert "&lt;script&gt;" in page
    assert html.escape(NASTY_NAME) in page
    assert 'http-equiv="Content-Security-Policy"' in page
    assert "default-src &#x27;none&#x27;" in page and "script-src &#x27;none&#x27;" in page
    assert "style-src &#x27;sha256-" in page
    assert page.count("<style>") == 1 and "javascript:" not in page.lower()
    assert "<div class=tw>" in page and "overflow-wrap:anywhere" in page
    assert page.count('href="') == 1 and 'href="https://github.com/' in page


def test_html_csp_hash_matches_the_stylesheet():
    import base64
    import hashlib

    digest = base64.b64encode(hashlib.sha256(html_report._CSS.encode()).digest()).decode()
    assert f"'sha256-{digest}'" in html_report.csp()


def test_html_for_an_empty_report():
    page = html_report.render(scanner.ScanReport(roots=["."]))
    assert "No findings." in page


def test_check_renderers():
    result = engine.check("(a+)+$", dynamic=False)
    out = text.render_check(result)
    assert "NOT CONFIRMED" in out and "[RDS001]" in out and "attack:" in out
    data = json.loads(json_out.render_check(result))
    assert data["status"] == "unconfirmed" and data["attack"]["pump"] == "a"
    assert "SAFE" in text.render_check(engine.check("abc"))
    assert "SKIPPED" in text.render_check(engine.check("("))


def test_bytes_and_control_characters_are_shown_as_literals():
    result = engine.check(b"(\\x00+)+$", dynamic=False)
    out = text.render_check(result)
    assert "b'(\\\\x00+)+$'" in out
    assert "\x00" not in out
