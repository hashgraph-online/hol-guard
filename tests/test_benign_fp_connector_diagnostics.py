"""Regression checks for bounded connector setup diagnostics."""
from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from typing import cast

import pytest

from codex_plugin_scanner.guard.runtime.local_cli_identity import UnlistedCliIdentity
from tests import benign_fp_gate_connectors as connectors


@pytest.mark.parametrize(
    ("reason", "failures", "identity_kind", "transport"),
    [
        (
            "native_client_timed_out[1 attempt(s),allowance=synthetic-private-marker,budget=2.50s]",
            [],
            "not_identified",
            "native_client_timed_out",
        ),
        (
            "native_client_deadline_exceeded: synthetic-private-marker",
            ["native_local_cli_identity_malformed"],
            "malformed",
            "native_client_deadline_exceeded",
        ),
        ("unexpected[synthetic-private-marker]", ["synthetic-private-marker"], "unavailable", "other"),
        (None, [], "not_identified", "none"),
    ],
)
def test_connector_setup_reports_only_allowlisted_categories(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    reason: str | None,
    failures: list[str],
    identity_kind: str,
    transport: str,
) -> None:
    monkeypatch.setattr(connectors, "bound_context_digest_home", lambda _home: nullcontext())
    monkeypatch.setattr(connectors, "track_local_cli_identity_failures", lambda: nullcontext(failures))
    monkeypatch.setattr(connectors, "identify_unlisted_cli", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(connectors, "native_context_failure_reason", lambda: reason)

    with pytest.raises(pytest.fail.Exception) as error:
        connectors._identify(connectors.ALLOWED_CLI, tmp_path, tmp_path / "guard-home")

    assert str(error.value) == (
        f"{connectors.ALLOWED_CLI} must identify as a local CLI "
        f"(identity={identity_kind}, transport={transport})"
    )


def test_connector_setup_preserves_successful_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    identity = cast(UnlistedCliIdentity, object())
    monkeypatch.setattr(connectors, "bound_context_digest_home", lambda _home: nullcontext())
    monkeypatch.setattr(connectors, "track_local_cli_identity_failures", lambda: nullcontext([]))
    monkeypatch.setattr(connectors, "identify_unlisted_cli", lambda *_args, **_kwargs: identity)

    def unexpected_failure_reason() -> str:
        pytest.fail("Successful identity must not inspect failure diagnostics.")

    monkeypatch.setattr(connectors, "native_context_failure_reason", unexpected_failure_reason)

    assert connectors._identify(connectors.ALLOWED_CLI, tmp_path, tmp_path / "guard-home") is identity
