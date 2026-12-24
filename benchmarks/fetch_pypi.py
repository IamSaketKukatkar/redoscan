"""Download the newest release of the most-downloaded PyPI packages for scanning.

Usage:  python benchmarks/fetch_pypi.py DEST_FOLDER [--limit N]

Safety rules, because this talks to the network and unpacks archives:

* https only, and only the hosts ``pypi.org`` and ``files.pythonhosted.org``;
* every request has a timeout, a size cap and bounded retries with backoff
  (``Retry-After`` is honoured, up to a limit);
* the SHA-256 of each download is checked against the one PyPI lists;
* only ``.py`` files are unpacked, each one size-capped, and a member whose
  path is absolute, contains ``..`` or is a link is refused;
* nothing that is downloaded is ever imported or executed.

The packages are written to DEST_FOLDER/<name>-<version>/, which must be
outside the repository: third-party code is not committed here.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ALLOWED_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})
USER_AGENT = "redoscan-benchmark/0.1.0"
TIMEOUT = 30
MAX_JSON_BYTES = 80 * 1024 * 1024
MAX_ARCHIVE_BYTES = 150 * 1024 * 1024
MAX_MEMBER_BYTES = 5 * 1024 * 1024
MAX_MEMBERS = 20_000
RETRIES = 3
MAX_RETRY_AFTER = 30.0
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class FetchError(Exception):
    pass


def check_url(url: str) -> str:
    """Refuse anything that is not https on an allowed host."""
    parts = urllib.parse.urlsplit(url)
    if (
        parts.scheme != "https"
        or parts.hostname not in ALLOWED_HOSTS
        or parts.username
        or parts.port not in (None, 443)
    ):
        raise FetchError(f"refusing URL outside the allowlist: {url}")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, max_bytes: int, opener=None, sleep=time.sleep) -> bytes:
    """GET ``url`` with a timeout, a size cap and bounded retries."""
    check_url(url)
    opener = opener or urllib.request.build_opener(_NoRedirect)
    last = "no attempt made"
    for attempt in range(RETRIES):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        try:
            with opener.open(request, timeout=TIMEOUT) as response:
                data = response.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise FetchError(f"response larger than {max_bytes} bytes: {url}")
            return data
        except urllib.error.HTTPError as exc:
            last = f"HTTP {exc.code}"
            if exc.code == 404:
                raise FetchError(f"not found: {url}") from None
            if exc.code not in (429, 500, 502, 503, 504):
                raise FetchError(f"{last} for {url}") from None
            delay = 2.0**attempt
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            if retry_after and retry_after.strip().isdigit():
                delay = min(float(retry_after), MAX_RETRY_AFTER)
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
            last = f"{type(exc).__name__}: {exc}"
            delay = 2.0**attempt
        if attempt < RETRIES - 1:
            sleep(delay)
    raise FetchError(f"giving up on {url} after {RETRIES} tries ({last})")


def choose_file(meta: dict) -> dict | None:
    """Pick one file of the newest release: a pure-Python wheel, else any wheel, else the sdist."""
    files = [f for f in meta.get("urls", []) if not f.get("yanked")]
    pure = [
        f for f in files if f.get("packagetype") == "bdist_wheel" and f["filename"].endswith("-none-any.whl")
    ]
    wheels = [f for f in files if f.get("packagetype") == "bdist_wheel"]
    sdists = [
        f for f in files if f.get("packagetype") == "sdist" and f["filename"].endswith((".tar.gz", ".zip"))
    ]
    for group in (pure, sdists, wheels):
        if group:
            return sorted(group, key=lambda f: f["filename"])[0]
    return None


def safe_member(name: str) -> str | None:
    """A relative path that stays inside the destination, or None to refuse the member."""
    name = name.replace("\\", "/")
    if not name.endswith(".py") or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts) or any("\x00" in p for p in parts):
        return None
    return "/".join(parts)


def unpack(data: bytes, filename: str, dest: str) -> int:
    """Write the ``.py`` members of a wheel or sdist under ``dest``; returns how many were written."""
    written = 0

    def save(name: str, content: bytes) -> None:
        nonlocal written
        target = os.path.join(dest, *name.split("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as handle:
            handle.write(content)
        written += 1

    if filename.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist()[:MAX_MEMBERS]:
                name = safe_member(info.filename)
                is_link = (info.external_attr >> 16) & 0o170000 == 0o120000
                if name is None or info.is_dir() or is_link or info.file_size > MAX_MEMBER_BYTES:
                    continue
                with archive.open(info) as member:
                    content = member.read(MAX_MEMBER_BYTES + 1)
                if len(content) <= MAX_MEMBER_BYTES:
                    save(name, content)
    elif filename.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for count, info in enumerate(archive):
                if count >= MAX_MEMBERS:
                    break
                name = safe_member(info.name)
                if name is None or not info.isreg() or info.size > MAX_MEMBER_BYTES:
                    continue
                member = archive.extractfile(info)
                if member is not None:
                    save(name, member.read(MAX_MEMBER_BYTES))
    else:
        raise FetchError(f"unknown archive type: {filename}")
    return written


def fetch_package(name: str, dest_root: str, opener=None) -> dict:
    if not _NAME.match(name):
        raise FetchError(f"bad package name: {name!r}")
    meta = json.loads(fetch(f"https://pypi.org/pypi/{name}/json", MAX_JSON_BYTES, opener))
    version = str(meta["info"]["version"])
    chosen = choose_file(meta)
    if chosen is None:
        raise FetchError(f"{name}: no wheel or sdist for {version}")
    if not _NAME.match(version.replace("+", "-").replace("!", "-")):
        raise FetchError(f"{name}: unexpected version string")
    dest = os.path.join(dest_root, f"{name}-{version}")
    record = {
        "name": name,
        "version": version,
        "file": chosen["filename"],
        "sha256": chosen["digests"]["sha256"],
    }
    if os.path.isdir(dest):
        record["cached"] = True
        return record
    data = fetch(chosen["url"], MAX_ARCHIVE_BYTES, opener)
    if hashlib.sha256(data).hexdigest() != chosen["digests"]["sha256"]:
        raise FetchError(f"{name}: SHA-256 does not match the one PyPI lists")
    tmp = dest + ".partial"
    os.makedirs(tmp, exist_ok=True)
    record["python_files"] = unpack(data, chosen["filename"], tmp)
    os.replace(tmp, dest)
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dest")
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    here = os.path.dirname(os.path.abspath(__file__))
    if os.path.commonpath([os.path.realpath(args.dest), os.path.dirname(here)]) == os.path.dirname(here):
        print("fetch_pypi: DEST must be outside the repository", file=sys.stderr)
        return 2
    with open(os.path.join(here, "top_packages.json"), encoding="utf-8") as handle:
        names = json.load(handle)["packages"][: max(1, args.limit)]
    os.makedirs(args.dest, exist_ok=True)
    records, failures = [], []
    for name in names:
        try:
            records.append(fetch_package(name, args.dest))
            print(f"ok   {name} {records[-1]['version']}")
        except (FetchError, KeyError, ValueError, zipfile.BadZipFile, tarfile.TarError, OSError) as exc:
            failures.append({"name": name, "error": str(exc)})
            print(f"FAIL {name}: {exc}")
    with open(os.path.join(args.dest, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(
            {"fetched": time.strftime("%Y-%m-%d"), "packages": records, "failures": failures},
            handle,
            indent=1,
        )
    print(f"{len(records)} fetched, {len(failures)} failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
