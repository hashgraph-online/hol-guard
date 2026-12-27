"""A streamed artifact is only accepted when all of it matches GitHub's digest."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import struct
import threading
import urllib.error
import zipfile
from collections.abc import Iterator
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from scripts.ci import artifact_download
from tests.support.ci_workflow import composite_action_steps

CONTENT = bytes(range(256)) * 2000


def _archive(method: int = zipfile.ZIP_STORED, names: tuple[str, ...] = ("state.tar.zst",)) -> bytes:
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", method) as archive:
        for name in names:
            archive.writestr(name, CONTENT)
    return packed.getvalue()


class _Server(ThreadingHTTPServer):
    # Many parts are asked for at once; the default queue of five drops some.
    request_queue_size = 64


class _Service:
    """GitHub's API and its storage, on one local port."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.digest: str | None = f"sha256:{hashlib.sha256(data).hexdigest()}"
        self.links = 0
        self.refusals = 0
        self.storage_credentials: list[str | None] = []
        service = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_arguments: Any) -> None:
                return None

            def _answer(self, code: int, body: bytes = b"", **headers: str) -> None:
                self.send_response(code)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if "/runs/5/artifacts" in self.path:
                    found = {"id": 9, "name": "state", "expired": False, "digest": service.digest}
                    body = {"artifacts": [{**found, "size_in_bytes": len(service.data)}]}
                    self._answer(200, json.dumps(body).encode())
                elif self.path.endswith("/artifacts/9/zip"):
                    service.links += 1
                    self._answer(302, Location=f"{service.url}/storage?link={service.links}")
                else:
                    service.storage_credentials.append(self.headers["Authorization"])
                    if service.refusals:
                        service.refusals -= 1
                        self._answer(403)
                        return
                    first, _, last = self.headers["Range"].removeprefix("bytes=").partition("-")
                    self._answer(206, service.data[int(first) : int(last) + 1])

        self.server = _Server(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Service]:
    running = _Service(_archive())
    monkeypatch.setattr(artifact_download, "PART_BYTES", 10_007)
    monkeypatch.setattr(artifact_download.time, "sleep", lambda _seconds: None)
    monkeypatch.setenv("GITHUB_API_URL", running.url)
    monkeypatch.setenv("GITHUB_REPOSITORY", "example-org/example")
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic")
    yield running
    running.server.shutdown()
    running.server.server_close()


def _run(capfdbinary: pytest.CaptureFixture[bytes]) -> tuple[int, bytes, bytes]:
    code = artifact_download.main(["--run-id", "5", "--name", "state"])
    captured = capfdbinary.readouterr()
    return code, captured.out, captured.err


def test_the_file_arrives_whole_and_in_order(service: _Service, capfdbinary) -> None:
    code, output, _ = _run(capfdbinary)
    assert code == 0
    assert output == CONTENT


def test_storage_never_sees_the_api_credential(service: _Service, capfdbinary) -> None:
    assert _run(capfdbinary)[0] == 0
    assert service.storage_credentials and set(service.storage_credentials) == {None}


def test_a_refused_link_is_replaced(service: _Service, capfdbinary) -> None:
    service.refusals = 1
    code, output, _ = _run(capfdbinary)
    assert (code, output) == (0, CONTENT)
    assert service.links == 2


def test_an_unavailable_store_fails_without_showing_the_link(service: _Service, capfdbinary) -> None:
    service.refusals = 10_000
    code, output, errors = _run(capfdbinary)
    assert (code, output) == (1, b"")
    assert b"storage?link" not in errors


@pytest.mark.parametrize("digest", ["sha256:" + "0" * 64, None])
def test_a_missing_or_different_digest_fails(service: _Service, capfdbinary, digest: str | None) -> None:
    service.digest = digest
    assert _run(capfdbinary)[0] == 1


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_only_verified_zip_is_parsed(tmp_path: Path, method: int) -> None:
    path = tmp_path / "verified.zip"
    path.write_bytes(_archive(method))
    output = io.BytesIO()
    artifact_download.verified_member(path, output)
    assert output.getvalue() == CONTENT


@pytest.mark.parametrize(
    "data",
    [_archive(names=("first", "second")), _archive(names=("wrong.tar.zst",)), b"not an archive" * 50, b"short"],
    ids=["two-files", "wrong-name", "not-an-archive", "too-short"],
)
def test_any_other_layout_is_refused_after_verification(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "verified.zip"
    path.write_bytes(data)
    output = io.BytesIO()
    with pytest.raises((artifact_download.DownloadError, zipfile.BadZipFile)):
        artifact_download.verified_member(path, output)
    assert output.getvalue() == b""


def test_a_lost_connection_is_tried_again(monkeypatch: pytest.MonkeyPatch) -> None:
    answers: list[Any] = [urllib.error.URLError("reset"), http.client.IncompleteRead(b"a"), b"ab", b"abcd"]

    class Response(io.BytesIO):
        status = 206

    def answer(_request: Any, timeout: int) -> Response:
        result = answers.pop(0)
        if isinstance(result, Exception):
            raise result
        return Response(result)

    monkeypatch.setattr(artifact_download.urllib.request, "urlopen", answer)
    monkeypatch.setattr(artifact_download.time, "sleep", lambda _seconds: None)
    link = artifact_download.Link(lambda: "https://storage.example/state")
    assert artifact_download.read_part(link, 0, 4) == b"abcd"


def test_a_refused_first_link_lookup_is_tried_again(service: _Service, monkeypatch: pytest.MonkeyPatch) -> None:
    refusal = urllib.error.HTTPError("https://github.com/", 403, "forbidden", Message(), None)
    answers: list[Any] = [refusal, f"{service.url}/storage?link=1"]

    def resolve() -> str:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(artifact_download.time, "sleep", lambda _seconds: None)
    assert artifact_download.read_part(artifact_download.Link(resolve), 0, 4) == service.data[:4]


def test_nothing_from_a_failed_stream_reaches_the_profile() -> None:
    find, stream = composite_action_steps("restore-compiler-state")
    assert find["id"] == "find"
    run = stream["run"]
    assert "set -o pipefail" in run
    assert 'stage=$("$python" scripts/ci/compiler_state.py stage --directory "$directory")' in run
    assert '--scratch "$stage" |' in run
    assert run.index("artifact_download.py") < run.index("compiler_state.py extract")
    assert run.index("compiler_state.py extract") < run.index("compiler_state.py place")
    assert 'if [ "$status" = 4 ]; then' in run
    assert 'if [ "$status" != 3 ]; then return "$status"; fi' in run
    assert "compiler_state.py discard" in run
    assert "download-artifact" not in str(stream)


def test_member_parser_never_sees_a_failed_raw_digest(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    data = _archive()
    monkeypatch.setattr(artifact_download, "read_in_order", lambda *_args: iter((data,)))

    def refuse(*_args):
        pytest.fail("ZIP parser was called before verification")

    monkeypatch.setattr(artifact_download, "_verified_member", refuse)
    with pytest.raises(artifact_download.DownloadError, match="recorded digest"):
        artifact_download.download_member(
            artifact_download.Link(lambda: ""), len(data), "0" * 64, io.BytesIO(), tmp_path
        )


def test_the_raw_download_never_parses_unverified_zip(monkeypatch: pytest.MonkeyPatch) -> None:
    data = b"not a ZIP, but the raw bytes must be digested"
    output = io.BytesIO()
    monkeypatch.setattr(artifact_download, "read_in_order", lambda *_args: iter((data,)))
    link = artifact_download.Link(lambda: "")
    with pytest.raises(artifact_download.DownloadError, match="recorded digest"):
        artifact_download.stream(link, len(data), "0" * 64, output)
    assert output.getvalue() == data


def test_a_zip_symlink_is_not_a_regular_member(tmp_path: Path) -> None:
    path = tmp_path / "verified.zip"
    with zipfile.ZipFile(path, "w") as archive:
        member = zipfile.ZipInfo("state.tar.zst")
        member.create_system = 3
        member.external_attr = 0o120777 << 16
        archive.writestr(member, "../file")
    with pytest.raises(artifact_download.DownloadError, match="invalid compiler-state ZIP member"):
        artifact_download.verified_member(path, io.BytesIO())


def test_zip64_member_works_after_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(zipfile, "ZIP64_LIMIT", 100)
    path = tmp_path / "verified.zip"
    path.write_bytes(_archive(zipfile.ZIP_DEFLATED))
    output = io.BytesIO()
    artifact_download.verified_member(path, output)
    assert output.getvalue() == CONTENT


def test_zip_metadata_size_is_bounded_before_large_read(tmp_path: Path) -> None:
    size = artifact_download.MAX_ZIP_READ + 1
    path = tmp_path / "verified.zip"
    end = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, size, 0, 0)
    path.write_bytes(b"\0" * size + end)
    with pytest.raises(artifact_download.DownloadError, match="metadata exceeds"):
        artifact_download.verified_member(path, io.BytesIO())


@pytest.mark.parametrize("flag", [0x8, 0x10, 0x40, 0x400])
def test_zip_dos_nonregular_flags_are_refused(flag: int, tmp_path: Path) -> None:
    path = tmp_path / "verified.zip"
    with zipfile.ZipFile(path, "w") as archive:
        member = zipfile.ZipInfo("state.tar.zst")
        member.create_system = 0
        member.external_attr = flag
        archive.writestr(member, b"data")
    with pytest.raises(artifact_download.DownloadError, match="invalid compiler-state ZIP member"):
        artifact_download.verified_member(path, io.BytesIO())
