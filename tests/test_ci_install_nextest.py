"""Transient release-download failures must not fail a CI build immediately."""

from __future__ import annotations

import io
from urllib.error import HTTPError, URLError

import pytest

from scripts.ci import install_nextest


def test_download_archive_retries_expired_release_redirect(monkeypatch, tmp_path):
    attempts = []
    sleeps = []

    def response(url, *, timeout):
        attempts.append((url, timeout))
        if len(attempts) < 3:
            raise HTTPError(url, 618, "jwt:expired", {}, None)
        return io.BytesIO(b"archive")

    monkeypatch.setattr(install_nextest, "urlopen", response)
    monkeypatch.setattr(install_nextest.time, "sleep", sleeps.append)
    destination = tmp_path / "cargo-nextest.tar.gz"

    install_nextest.download_archive("https://example.test/nextest.tar.gz", destination)

    assert destination.read_bytes() == b"archive"
    assert attempts == [
        ("https://example.test/nextest.tar.gz", 60),
        ("https://example.test/nextest.tar.gz", 60),
        ("https://example.test/nextest.tar.gz", 60),
    ]
    assert sleeps == [1, 2]


def test_download_archive_reports_exhausted_retries(monkeypatch, tmp_path):
    attempts = []

    def response(url, *, timeout):
        attempts.append((url, timeout))
        raise HTTPError(url, 503, "temporarily unavailable", {}, None)

    monkeypatch.setattr(install_nextest, "urlopen", response)
    monkeypatch.setattr(install_nextest.time, "sleep", lambda _delay: None)

    destination = tmp_path / "cargo-nextest.tar.gz"
    with pytest.raises(RuntimeError, match="failed after 3 attempts"):
        install_nextest.download_archive("https://example.test/nextest.tar.gz", destination)

    assert len(attempts) == 3
    assert not destination.exists()


def test_download_archive_retries_network_error_then_succeeds(monkeypatch, tmp_path):
    attempts = []

    def response(url, *, timeout):
        attempts.append((url, timeout))
        if len(attempts) == 1:
            raise URLError("connection reset")
        return io.BytesIO(b"archive")

    monkeypatch.setattr(install_nextest, "urlopen", response)
    monkeypatch.setattr(install_nextest.time, "sleep", lambda _delay: None)
    destination = tmp_path / "cargo-nextest.tar.gz"

    install_nextest.download_archive("https://example.test/nextest.tar.gz", destination)

    assert destination.read_bytes() == b"archive"
    assert len(attempts) == 2
