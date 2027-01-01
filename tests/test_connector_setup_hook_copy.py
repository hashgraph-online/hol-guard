"""Every harness renderer carries the connector setup reason by blocked-request mode.

An MCP server's default mode keeps the reason, the computed redirect and the safe-alternative
guidance, with no approval link and no approval step; ``ask`` mode keeps the inbox wait and the
link. A local CLI or script is an ordinary review in both modes: the inbox wait and the link.
Rust renders the same strings from the shared vectors.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from codex_plugin_scanner.guard.blocked_request_mode import SAFE_ALTERNATIVE_GUIDANCE
from codex_plugin_scanner.guard.native_runtime import native_runtime_status
from tests.native_connector_oracles import assert_native_configured_identity_matches_oracle, connector_setup_reason

_TESTDATA = Path(__file__).resolve().parents[1] / "rust" / "crates" / "guard-runtime" / "testdata"
_DEFAULT = connector_setup_reason("echo-mcp", "mcp", ask=False)


def _vectors(name: str) -> list[dict[str, object]]:
    return json.loads((_TESTDATA / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", _vectors("connector_setup_reason_vectors.json"))
def test_reason_matches_the_rust_vectors(case: dict[str, object]) -> None:
    permitted = case["permitted"]
    assert isinstance(permitted, list)
    text = connector_setup_reason(
        str(case["name"]),
        str(case["surface"]),
        ask=bool(case["ask"]),
        permitted=permitted,
        approvable=bool(case["approvable"]),
    )
    assert text == case["text"]


def test_default_mode_names_only_computed_redirects() -> None:
    assert "Permitted on this device" not in _DEFAULT
    redirected = connector_setup_reason("echo-mcp", "mcp", ask=False, permitted=("echo",))
    assert redirected.endswith(f"Permitted on this device: `echo`. {SAFE_ALTERNATIVE_GUIDANCE}")
    assert "ask the user" not in redirected.lower()


@pytest.mark.parametrize("surface", ["cli", "package-scripts"])
@pytest.mark.parametrize("ask", [False, True])
def test_a_local_tool_is_an_ordinary_review_waiting_for_the_users_approval(surface: str, ask: bool) -> None:
    text = connector_setup_reason("lanectl", surface, ask=ask)
    assert "waiting for the user's approval" in text
    assert "hol-guard approvals" in text
    assert SAFE_ALTERNATIVE_GUIDANCE not in text
    assert "seek permission" not in text


def test_a_local_tool_no_approval_can_release_stays_a_plain_block() -> None:
    text = connector_setup_reason("lanectl", "cli", ask=False, approvable=False)
    assert text.endswith(SAFE_ALTERNATIVE_GUIDANCE)


def test_native_configured_identity_matches_the_retired_python_oracle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    override = os.environ.get("HOL_GUARD_NATIVE_BINARY")
    expected = Path(override).expanduser().resolve(strict=True) if override else None
    if expected is not None:
        assert expected.is_file()
        # The ordinary CI planner detects this real runtime fixture use.
        # Installed-wheel runs without an override retain bundled auto mode.
        assert request.getfixturevalue("native_hook_force") == expected
    else:
        monkeypatch.setenv("HOL_GUARD_NATIVE", "auto")
    status = native_runtime_status()
    assert status.available and status.compatible and status.identity is not None
    if expected is not None:
        assert status.identity.path.resolve() == expected
    else:
        # Auto admits only the version-matched bundled runtime and its manifest.
        assert status.manifest is not None
    assert_native_configured_identity_matches_oracle(tmp_path)
