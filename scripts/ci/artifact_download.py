"""Stream the one file inside a workflow artifact to standard output.

The usual download action reads an artifact over a single connection and writes
it to disk before anything can unpack it. For a saved compiler state of two
gigabytes that takes longer than some of the builds it speeds up. This reads
several parts at once and passes them on in order, so unpacking runs meanwhile.

The exit code is zero only when every byte matched the digest GitHub recorded.
A caller must discard what it unpacked after any other exit code.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, BinaryIO

PART_BYTES = 16 * 1024 * 1024
CONNECTIONS = 16
ATTEMPTS = 4
TIMEOUT_SECONDS = 30
# GitHub signs a download link for about a minute.
LINK_SECONDS = 30
_LOCAL_HEADER = struct.Struct("<4s5H3I2H")
_CENTRAL_HEADER = struct.Struct("<4s6H3I5H2I")
_END_RECORD = struct.Struct("<4s4H2IH")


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
                data = response.read()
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


def stored_member(head: bytes, tail: bytes, size: int) -> tuple[int, int]:
    """Return where the archive's only file begins and ends.

    Only the layout the upload action gives an uncompressed artifact counts: one
    file, stored as it is. Anything else is refused, and the caller falls back.
    """
    end = tail.rfind(b"PK\x05\x06")
    if end < 0 or len(tail) - end < _END_RECORD.size:
        raise DownloadError("the archive has no end record")
    _, _, _, _, entries, _, directory, _ = _END_RECORD.unpack_from(tail, end)
    position = directory - (size - len(tail))
    if entries != 1 or not 0 <= position <= len(tail) - _CENTRAL_HEADER.size:
        raise DownloadError("the archive does not hold exactly one file")
    central = _CENTRAL_HEADER.unpack_from(tail, position)
    local = _LOCAL_HEADER.unpack_from(head)
    method, packed, unpacked, offset = central[4], central[8], central[9], central[16]
    start = _LOCAL_HEADER.size + local[9] + local[10]
    if (
        central[0] != b"PK\x01\x02"
        or local[0] != b"PK\x03\x04"
        or method != 0
        or packed != unpacked
        or offset != 0
        or start + packed > directory
    ):
        raise DownloadError("the archive's file is not stored as it is")
    return start, start + packed


def stream(link: Link, size: int, digest: str, output: BinaryIO) -> None:
    """Write the artifact's file to `output`, then check everything that was read."""
    if size < _LOCAL_HEADER.size + _CENTRAL_HEADER.size + _END_RECORD.size:
        raise DownloadError("the artifact is too small to be an archive")
    tail = read_part(link, max(0, size - 65536), size)
    head = read_part(link, 0, min(size, 65536))
    start, stop = stored_member(head, tail, size)
    seen = hashlib.sha256()
    position = 0
    for part in read_in_order(link, size):
        seen.update(part)
        output.write(memoryview(part)[max(0, start - position) : max(0, stop - position)])
        position += len(part)
    output.flush()
    if seen.hexdigest() != digest:
        raise DownloadError("the artifact does not match its recorded digest")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--name", required=True)
    arguments = parser.parse_args(argv)
    try:
        artifact_id, size, digest = find_artifact(os.environ, arguments.run_id, arguments.name)
        link = Link(lambda: resolve_link(os.environ, artifact_id))
        started = time.monotonic()
        stream(link, size, digest, sys.stdout.buffer)
    except (
        DownloadError,
        OSError,
        http.client.HTTPException,
        KeyError,
        TypeError,
        ValueError,
        struct.error,
    ) as error:
        # An address in the message could carry the signed link.
        detail = f": {error}" if isinstance(error, DownloadError) else ""
        print(f"::warning::Streaming the artifact failed ({type(error).__name__}{detail}).", file=sys.stderr)
        return 1
    print(f"Streamed {size / 1e6:.0f} MB in {time.monotonic() - started:.0f} s.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
