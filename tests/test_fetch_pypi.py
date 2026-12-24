"""The benchmark downloader, tested with a fake opener: no test touches the network."""

import hashlib
import importlib.util
import io
import json
import os
import tarfile
import urllib.error
import zipfile
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "fetch_pypi", Path(__file__).resolve().parent.parent / "benchmarks" / "fetch_pypi.py"
)
fetch_pypi = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fetch_pypi)


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeOpener:
    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request.full_url, timeout, request.get_header("User-agent")))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return FakeResponse(reply)


def http_error(code, headers=None):
    return urllib.error.HTTPError("https://pypi.org/x", code, "err", headers or {}, None)


@pytest.mark.parametrize(
    "url",
    [
        "http://pypi.org/pypi/x/json",
        "https://evil.example/pypi/x/json",
        "https://pypi.org.evil.example/x",
        "https://user@pypi.org/x",
        "https://pypi.org:8443/x",
        "file:///etc/passwd",
        "ftp://files.pythonhosted.org/x",
    ],
)
def test_urls_outside_the_allowlist_are_refused(url):
    with pytest.raises(fetch_pypi.FetchError):
        fetch_pypi.check_url(url)


def test_allowed_urls_pass():
    assert fetch_pypi.check_url("https://pypi.org/pypi/x/json")
    assert fetch_pypi.check_url("https://files.pythonhosted.org/packages/a/b/c.whl")


def test_fetch_sends_a_plain_user_agent_and_a_timeout():
    opener = FakeOpener([b"hello"])
    assert fetch_pypi.fetch("https://pypi.org/pypi/x/json", 100, opener) == b"hello"
    _url, timeout, agent = opener.requests[0]
    assert timeout == fetch_pypi.TIMEOUT and agent == "redoscan-benchmark/0.1.0"


def test_fetch_retries_on_429_and_honours_retry_after():
    naps = []
    opener = FakeOpener([http_error(429, {"Retry-After": "7"}), http_error(503), b"ok"])
    assert fetch_pypi.fetch("https://pypi.org/x", 100, opener, sleep=naps.append) == b"ok"
    assert naps == [7.0, 2.0]
    naps.clear()
    opener = FakeOpener([http_error(429, {"Retry-After": "99999"}), b"ok"])
    fetch_pypi.fetch("https://pypi.org/x", 100, opener, sleep=naps.append)
    assert naps == [fetch_pypi.MAX_RETRY_AFTER]


def test_fetch_gives_up_after_bounded_retries():
    naps = []
    opener = FakeOpener([TimeoutError("slow")] * 3)
    with pytest.raises(fetch_pypi.FetchError, match="giving up"):
        fetch_pypi.fetch("https://pypi.org/x", 100, opener, sleep=naps.append)
    assert len(opener.requests) == 3 and len(naps) == 2


def test_fetch_does_not_retry_404_or_403():
    for code in (404, 403):
        opener = FakeOpener([http_error(code), b"never"])
        with pytest.raises(fetch_pypi.FetchError):
            fetch_pypi.fetch("https://pypi.org/x", 100, opener, sleep=lambda s: None)
        assert len(opener.requests) == 1


def test_fetch_enforces_the_size_cap():
    with pytest.raises(fetch_pypi.FetchError, match="larger than"):
        fetch_pypi.fetch("https://pypi.org/x", 10, FakeOpener([b"x" * 11]))


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("pkg/mod.py", "pkg/mod.py"),
        ("./pkg//mod.py", "pkg/mod.py"),
        ("pkg\\win\\mod.py", "pkg/win/mod.py"),
        ("../evil.py", None),
        ("pkg/../../evil.py", None),
        ("/abs/evil.py", None),
        ("C:\\evil.py", None),
        ("pkg/data.so", None),
        ("pkg/readme.txt", None),
    ],
)
def test_safe_member(name, expected):
    assert fetch_pypi.safe_member(name) == expected


def make_wheel(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def test_unpack_wheel_keeps_only_safe_python_files(tmp_path):
    data = make_wheel(
        {"pkg/a.py": "x = 1\n", "pkg/b.txt": "no", "../escape.py": "bad", "pkg/sub/c.py": "y = 2\n"}
    )
    assert fetch_pypi.unpack(data, "pkg-1.0-py3-none-any.whl", str(tmp_path / "out")) == 2
    found = sorted(
        str(p.relative_to(tmp_path)).replace(os.sep, "/") for p in tmp_path.rglob("*") if p.is_file()
    )
    assert found == ["out/pkg/a.py", "out/pkg/sub/c.py"]


def test_unpack_sdist_skips_links_and_traversal(tmp_path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in (("pkg-1.0/pkg/a.py", b"x = 1\n"), ("pkg-1.0/../../evil.py", b"bad")):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
        link = tarfile.TarInfo("pkg-1.0/pkg/link.py")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        archive.addfile(link)
    assert fetch_pypi.unpack(buffer.getvalue(), "pkg-1.0.tar.gz", str(tmp_path / "out")) == 1
    assert not (tmp_path / "evil.py").exists()
    with pytest.raises(fetch_pypi.FetchError):
        fetch_pypi.unpack(b"", "pkg-1.0.exe", str(tmp_path / "out2"))


def test_fetch_package_checks_the_hash(tmp_path):
    wheel = make_wheel({"pkg/a.py": "x = 1\n"})
    meta = {
        "info": {"version": "1.0"},
        "urls": [
            {
                "packagetype": "bdist_wheel",
                "filename": "pkg-1.0-py3-none-any.whl",
                "url": "https://files.pythonhosted.org/packages/pkg-1.0-py3-none-any.whl",
                "digests": {"sha256": hashlib.sha256(wheel).hexdigest()},
            }
        ],
    }
    record = fetch_pypi.fetch_package("pkg", str(tmp_path), FakeOpener([json.dumps(meta).encode(), wheel]))
    assert record["version"] == "1.0" and record["python_files"] == 1
    assert (tmp_path / "pkg-1.0" / "pkg" / "a.py").exists()
    meta["info"]["version"] = "2.0"
    with pytest.raises(fetch_pypi.FetchError, match="SHA-256"):
        fetch_pypi.fetch_package(
            "pkg", str(tmp_path), FakeOpener([json.dumps(meta).encode(), wheel + b"tampered"])
        )
    assert not (tmp_path / "pkg-2.0").exists()


def test_fetch_package_rejects_bad_names_and_off_list_download_urls(tmp_path):
    with pytest.raises(fetch_pypi.FetchError):
        fetch_pypi.fetch_package("../evil", str(tmp_path), FakeOpener([]))
    meta = {
        "info": {"version": "1.0"},
        "urls": [
            {
                "packagetype": "sdist",
                "filename": "pkg-1.0.tar.gz",
                "url": "https://evil.example/pkg-1.0.tar.gz",
                "digests": {"sha256": "0" * 64},
            }
        ],
    }
    with pytest.raises(fetch_pypi.FetchError, match="allowlist"):
        fetch_pypi.fetch_package("pkg", str(tmp_path), FakeOpener([json.dumps(meta).encode()]))


def test_choose_file_prefers_a_pure_wheel_then_sdist():
    files = [
        {"packagetype": "bdist_wheel", "filename": "p-1-cp312-cp312-win_amd64.whl"},
        {"packagetype": "sdist", "filename": "p-1.tar.gz"},
        {"packagetype": "bdist_wheel", "filename": "p-1-py3-none-any.whl"},
    ]
    assert fetch_pypi.choose_file({"urls": files})["filename"] == "p-1-py3-none-any.whl"
    assert fetch_pypi.choose_file({"urls": files[:2]})["filename"] == "p-1.tar.gz"
    assert fetch_pypi.choose_file({"urls": files[:1]})["filename"].endswith("win_amd64.whl")
    assert (
        fetch_pypi.choose_file({"urls": [{"packagetype": "sdist", "filename": "p.tar.gz", "yanked": True}]})
        is None
    )
