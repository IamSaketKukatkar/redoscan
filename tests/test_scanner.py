import os
import sys

import pytest

from redoscan import scanner

VULN = 'import re\nX = re.compile(r"^(a+)+$")\n'
SAFE = 'import re\nY = re.compile(r"^\\d+$")\n'


def write(path, text, encoding="utf-8", newline="\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding=encoding, newline=newline) as handle:
        handle.write(text)
    return path


def static_scan(*roots, **kw):
    return scanner.scan_paths([str(r) for r in roots], dynamic=False, **kw)


def test_scans_a_folder_and_reports_forward_slash_paths(tmp_path):
    write(tmp_path / "pkg" / "a.py", VULN)
    write(tmp_path / "pkg" / "sub" / "b.py", SAFE)
    write(tmp_path / "pkg" / "notes.txt", VULN)
    report = static_scan(tmp_path)
    assert report.files_scanned == 2 and report.regexes == 2 and report.distinct == 2
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.file.endswith("pkg/a.py") and "\\" not in finding.file
    assert finding.occurrence.line == 2 and finding.result.rule == "RDS001"


def test_single_file_argument_and_duplicates(tmp_path):
    target = write(tmp_path / "one.py", VULN)
    report = static_scan(target, target, tmp_path)
    assert report.files_scanned == 1 and len(report.findings) == 1


def test_the_same_regex_is_analysed_once(tmp_path):
    write(tmp_path / "a.py", VULN)
    write(tmp_path / "b.py", VULN + VULN.replace("X", "Z"))
    report = static_scan(tmp_path)
    assert report.regexes == 3 and report.distinct == 1 and len(report.findings) == 3
    assert len({id(f.result) for f in report.findings}) == 1


def test_missing_path_is_a_scan_error(tmp_path):
    with pytest.raises(scanner.ScanError, match="does not exist"):
        static_scan(tmp_path / "nope")


def test_empty_folder_and_empty_file(tmp_path):
    assert static_scan(tmp_path).files_scanned == 0
    write(tmp_path / "empty.py", "")
    report = static_scan(tmp_path)
    assert report.files_scanned == 1 and report.findings == [] and report.skipped_files == []


def test_default_and_custom_excludes(tmp_path):
    write(tmp_path / ".venv" / "lib" / "x.py", VULN)
    write(tmp_path / "node_modules" / "y.py", VULN)
    write(tmp_path / "tests" / "z.py", VULN)
    write(tmp_path / "keep.py", VULN)
    assert len(static_scan(tmp_path).findings) == 2
    assert len(static_scan(tmp_path, excludes=["tests"]).findings) == 1
    assert len(static_scan(tmp_path, excludes=["k*.py", "tests"]).findings) == 0


def test_oversized_binary_and_undecodable_files_are_skipped_with_a_note(tmp_path):
    write(tmp_path / "big.py", VULN + "# " + "x" * 5000 + "\n")
    (tmp_path / "binary.py").write_bytes(b"\x00\x01\x02" + VULN.encode())
    (tmp_path / "latin.py").write_bytes(b"# caf\xe9\n" + VULN.encode())
    write(tmp_path / "broken.py", "def f(:\n")
    write(tmp_path / "ok.py", VULN)
    report = static_scan(tmp_path, max_file_bytes=1000)
    reasons = {os.path.basename(p): r for p, r in report.skipped_files}
    assert "larger than 1000 bytes" in reasons["big.py"]
    assert reasons["binary.py"] == "binary file"
    assert "not valid text" in reasons["latin.py"]
    assert "not valid Python" in reasons["broken.py"]
    assert report.files_scanned == 1 and len(report.findings) == 1


def test_declared_encoding_bom_and_crlf_are_read_correctly(tmp_path):
    (tmp_path / "latin.py").write_bytes(
        b"# -*- coding: latin-1 -*-\r\nimport re\r\n# caf\xe9\r\nre.compile('(a+)+$')\r\n"
    )
    (tmp_path / "bom.py").write_bytes(b"\xef\xbb\xbf" + VULN.encode())
    report = static_scan(tmp_path)
    assert report.files_scanned == 2 and report.skipped_files == []
    assert sorted(f.occurrence.line for f in report.findings) == [2, 4]


def test_unicode_file_names_and_patterns(tmp_path):
    name = "caf\u00e9_\U0001f600.py"
    try:
        write(tmp_path / name, 'import re\nre.compile("(\U0001f600+)+$")\n')
    except (OSError, UnicodeError):
        pytest.skip("this file system cannot store the test file name")
    report = static_scan(tmp_path)
    assert len(report.findings) == 1 and report.findings[0].file.endswith(name)


def test_symlinks_are_not_followed_out_of_the_tree(tmp_path):
    outside = tmp_path / "outside"
    write(outside / "secret.py", VULN)
    root = tmp_path / "root"
    write(root / "real.py", SAFE)
    try:
        os.symlink(outside, root / "linked_dir", target_is_directory=True)
        os.symlink(outside / "secret.py", root / "linked_file.py")
        os.symlink(root / "real.py", root / "alias.py")
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links are not available here (needs a privilege on Windows)")
    report = static_scan(root)
    assert report.findings == []
    assert report.files_scanned == 1  # real.py once; alias.py is the same file
    reasons = sorted(r for _, r in report.skipped_files)
    assert any("link to a folder" in r for r in reasons)
    assert any("points outside" in r for r in reasons)


def test_permission_error_is_a_note_not_a_crash(tmp_path, monkeypatch):
    target = write(tmp_path / "locked.py", VULN)
    real_open = open

    def fake_open(path, *args, **kwargs):
        if os.fspath(path) == str(target):
            raise PermissionError(13, "Permission denied")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", fake_open)
    report = static_scan(tmp_path)
    assert report.skipped_files == [(str(target).replace(os.sep, "/"), "permission denied")]


def test_read_source_on_a_folder_and_a_missing_file(tmp_path):
    assert scanner.read_source(str(tmp_path), 100)[1] == "is a folder"
    assert scanner.read_source(str(tmp_path / "gone.py"), 100)[1] == "file not found"


def test_windows_style_separators_are_normalised(monkeypatch):
    monkeypatch.setattr(scanner.os, "sep", "\\")
    assert scanner._display("C:\\repo\\pkg\\mod.py") == "C:/repo/pkg/mod.py"


def test_suppressed_findings_are_kept_but_not_active(tmp_path):
    write(
        tmp_path / "a.py",
        'import re\nre.compile("(a+)+$")  # redoscan: ignore[RDS001]\nre.compile("(b+)+$")  # redoscan: ignore[RDS002]\n',
    )
    report = static_scan(tmp_path)
    assert len(report.findings) == 2 and len(report.active()) == 1
    assert report.active()[0].result.pattern == "(b+)+$"


def test_end_to_end_scan_with_measurement(tmp_path, quick):
    write(tmp_path / "app.py", VULN + SAFE + 'Z = re.search(r"(b+)+", "text")\n')
    seen = []
    report = scanner.scan_paths(
        [str(tmp_path)], settings=quick, jobs=2, progress=lambda d, t: seen.append((d, t))
    )
    assert report.count("exponential") == 1
    assert report.count("unconfirmed") == 1
    assert seen and seen[-1] == (2, 2)
    assert report.confirm_seconds > 0


@pytest.mark.skipif(sys.platform == "win32", reason="chmod cannot make a file unreadable on Windows")
def test_really_unreadable_file(tmp_path):
    target = write(tmp_path / "secret.py", VULN)
    os.chmod(target, 0)
    try:
        if os.access(target, os.R_OK):
            pytest.skip("running as a user that ignores file permissions")
        report = static_scan(tmp_path)
        assert report.skipped_files[0][1] == "permission denied"
    finally:
        os.chmod(target, 0o644)
