"""Download a compiler-state artifact, then read its verified ZIP member.

Parallel range reads keep the download fast. The complete artifact must match
GitHub's recorded digest before the same private file is parsed as ZIP.
Never give unverified output to the member reader.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any, BinaryIO

PART_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_BYTES = 8 * 1024**3
MAX_ZIP_READ = 1024**2
CONNECTIONS = 16
ATTEMPTS = 4
TIMEOUT_SECONDS = 30
# GitHub signs a download link for about a minute.
LINK_SECONDS = 30


class DownloadError(Exception):
    """The artifact is missing, damaged, or not laid out as expected."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Hand the storage link back, so the API credential is never sent to it."""

    def redirect_request(self, *_arguments: Any, **_options: Any) -> None:
        return None


class Link:
    """A signed storage link that is renewed before it expires."""

    def __init__(self, resolve: Callable[[], str]) -> None:
        self._resolve = resolve
        self._lock = threading.Lock()
        self._url = ""
        self._made = 0.0

    def url(self, refused: str = "") -> str:
        """Return a usable link; `refused` names one that storage turned down."""
        with self._lock:
            if not self._url or self._url == refused or time.monotonic() - self._made > LINK_SECONDS:
                self._url = self._resolve()
                self._made = time.monotonic()
            return self._url


def _api_request(environment: Mapping[str, str], path: str) -> urllib.request.Request:
    root = environment.get("GITHUB_API_URL", "https://api.github.com")
    return urllib.request.Request(
        f"{root}/repos/{environment['GITHUB_REPOSITORY']}/{path}",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {environment['GITHUB_TOKEN']}",
        },
    )


def find_artifact(environment: Mapping[str, str], run_id: int, name: str) -> tuple[int, int, str]:
    """Return the identifier, size and SHA-256 digest of one run's artifact."""
    query = f"actions/runs/{run_id}/artifacts?per_page=100&name={urllib.parse.quote(name, safe='')}"
    with urllib.request.urlopen(_api_request(environment, query), timeout=TIMEOUT_SECONDS) as response:
        listed = json.load(response)["artifacts"]
    found = [artifact for artifact in listed if artifact["name"] == name and not artifact["expired"]]
    if len(found) != 1:
        raise DownloadError("the run does not have exactly one such artifact")
    digest = re.fullmatch(r"sha256:([0-9a-f]{64})", found[0].get("digest") or "")
    if digest is None:
        raise DownloadError("the artifact has no recorded digest")
    return found[0]["id"], found[0]["size_in_bytes"], digest[1]


def resolve_link(environment: Mapping[str, str], artifact_id: int) -> str:
    request = _api_request(environment, f"actions/artifacts/{artifact_id}/zip")
    try:
        urllib.request.build_opener(_NoRedirect).open(request, timeout=TIMEOUT_SECONDS).close()
    except urllib.error.HTTPError as answer:
        with answer:
            location = answer.headers.get("Location")
            if answer.code == 302 and location:
                return location
        raise
    raise DownloadError("the API did not answer with a storage link")


def read_part(link: Link, start: int, stop: int) -> bytes:
    """Read the bytes from `start` up to `stop`, trying again after a failure."""
    url = refused = ""
    for attempt in range(ATTEMPTS):
        try:
            url = link.url(refused)
            request = urllib.request.Request(url, headers={"Range": f"bytes={start}-{stop - 1}"})
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                if response.status != 206:
                    raise DownloadError("storage ignored the requested range")
                data = response.read(stop - start + 1)
            if len(data) == stop - start:
                return data
        except (OSError, http.client.HTTPException) as error:
            if attempt == ATTEMPTS - 1:
                raise
            if isinstance(error, urllib.error.HTTPError) and error.code == 403:
                refused = url
        time.sleep(attempt)
    raise DownloadError("storage kept returning short parts")


def read_in_order(link: Link, size: int) -> Iterator[bytes]:
    """Yield the whole artifact in order while later parts are still arriving."""
    starts = iter(range(0, size, PART_BYTES))
    waiting: deque[Future[bytes]] = deque()
    pool = ThreadPoolExecutor(CONNECTIONS)
    try:
        while True:
            while len(waiting) < CONNECTIONS and (start := next(starts, None)) is not None:
                waiting.append(pool.submit(read_part, link, start, min(start + PART_BYTES, size)))
            if not waiting:
                return
            yield waiting.popleft().result()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def stream(link: Link, size: int, digest: str, output: BinaryIO) -> None:
    """Write and digest the whole raw ZIP, with no parsing before verification."""
    if not 0 < size <= MAX_ARCHIVE_BYTES:
        raise DownloadError("the compiler-state artifact exceeds its size limit")
    seen = hashlib.sha256()
    position = 0
    for part in read_in_order(link, size):
        position += len(part)
        if position > size:
            raise DownloadError("the artifact exceeds its recorded size")
        seen.update(part)
        output.write(part)
    output.flush()
    if position != size or seen.hexdigest() != digest:
        raise DownloadError("the artifact does not match its recorded digest")


class BoundedZipInput:
    """Reject large parser reads before ZipFile allocates metadata buffers."""

    def __init__(self, source: BinaryIO, size: int) -> None:
        self.source = source
        self.size = size

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.source.seek(offset, whence)

    def tell(self) -> int:
        return self.source.tell()

    def seekable(self) -> bool:
        return self.source.seekable()

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            size = max(0, self.size - self.source.tell())
        if size > MAX_ZIP_READ:
            raise DownloadError("compiler-state ZIP metadata exceeds its read limit")
        return self.source.read(size)


def _verified_member(source: BinaryIO, size: int, output: BinaryIO) -> None:
    """Parse only the same complete private bytes whose digest was verified."""
    if not 0 < size <= MAX_ARCHIVE_BYTES:
        raise DownloadError("the compiler-state artifact exceeds its size limit")
    source.seek(0)
    with zipfile.ZipFile(BoundedZipInput(source, size)) as archive:
        _read_member(archive, output)


def verified_member(path: Path, output: BinaryIO) -> None:
    """Test the ZIP layout parser on a fixture already considered verified."""
    with path.open("rb") as source:
        _verified_member(source, os.fstat(source.fileno()).st_size, output)


def download_member(link: Link, size: int, digest: str, output: BinaryIO, scratch: Path | None) -> None:
    # A private temporary file avoids parsing any bytes before full verification
    # and avoids reopening a path that could name a different file.
    with tempfile.TemporaryFile(mode="w+b", dir=scratch) as raw:
        stream(link, size, digest, raw)
        _verified_member(raw, size, output)


def _read_member(archive: zipfile.ZipFile, output: BinaryIO) -> None:
    members = archive.infolist()
    if len(members) != 1:
        raise DownloadError("the archive does not hold exactly one file")
    member = members[0]
    mode = member.external_attr >> 16
    if (
        member.filename != "state.tar.zst"
        or member.orig_filename != member.filename
        or member.is_dir()
        or stat.S_IFMT(mode) not in {0, stat.S_IFREG}
        or member.external_attr & 0x458
        or member.flag_bits & 1
        or member.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
        or not 0 < member.file_size <= MAX_ARCHIVE_BYTES
    ):
        raise DownloadError("invalid compiler-state ZIP member")
    # ZIP validates member CRC and local identity while streaming. The
    # caller also checks the decompressor and strict tar parser exit codes.
    with archive.open(member) as source:
        shutil.copyfileobj(source, output)
    output.flush()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--scratch", type=Path)
    arguments = parser.parse_args(argv)
    try:
        artifact_id, size, digest = find_artifact(os.environ, arguments.run_id, arguments.name)
        link = Link(lambda: resolve_link(os.environ, artifact_id))
        started = time.monotonic()
        download_member(link, size, digest, sys.stdout.buffer, arguments.scratch)
    except (
        DownloadError,
        OSError,
        http.client.HTTPException,
        KeyError,
        TypeError,
        ValueError,
        EOFError,
        zipfile.BadZipFile,
        RuntimeError,
    ) as error:
        # An address in the message could carry the signed link.
        detail = f": {error}" if isinstance(error, DownloadError) else ""
        print(f"::warning::Streaming the artifact failed ({type(error).__name__}{detail}).", file=sys.stderr)
        return 1
    print(f"Streamed {size / 1e6:.0f} MB in {time.monotonic() - started:.0f} s.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
