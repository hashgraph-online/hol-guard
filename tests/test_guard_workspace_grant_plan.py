"""The grant fields of a workspace sandbox plan, read through native authority."""

from __future__ import annotations

from pathlib import Path

import pytest

from codex_plugin_scanner.guard.runtime import restricted_workspace as workspace_sink
from codex_plugin_scanner.guard.runtime.restricted_pytest import RestrictedPytestError
from codex_plugin_scanner.guard.runtime.restricted_workspace_grants import (
    PLAN_FIELDS,
    ExpectedGrant,
)
from tests.test_guard_restricted_workspace import plan


def test_the_plan_names_its_grant_fields() -> None:
    assert {"grant_identity_hash", "capabilities"} <= PLAN_FIELDS
    assert len(PLAN_FIELDS) == 20


@pytest.fixture(autouse=True)
def macos_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(workspace_sink, "_host_backend", lambda: "macos-seatbelt")


def test_a_base_plan_with_empty_grant_fields_is_accepted(tmp_path: Path) -> None:
    accepted = workspace_sink._validated_plan(plan(tmp_path, "make"), "make", tmp_path)
    assert accepted["grant_identity_hash"] is None
    assert accepted["capabilities"] == []


@pytest.mark.parametrize(
    "changes",
    [
        {"capabilities": ["network"]},
        {"capabilities": ["loopback-network"]},
        {"capabilities": "loopback-network"},
        {"grant_identity_hash": "a" * 64},
        {
            "profile_version": "workspace-contained-grant-v1",
            "grant_identity_hash": "a" * 64,
            "capabilities": ["loopback-network"],
        },
    ],
)
def test_a_grant_the_runner_was_not_given_is_rejected(tmp_path: Path, changes: dict[str, object]) -> None:
    with pytest.raises(RestrictedPytestError):
        workspace_sink._validated_plan(plan(tmp_path, "make", **changes), "make", tmp_path)


def test_a_plan_missing_a_grant_field_is_rejected(tmp_path: Path) -> None:
    missing = plan(tmp_path, "make")
    del missing["capabilities"]
    with pytest.raises(RestrictedPytestError):
        workspace_sink._validated_plan(missing, "make", tmp_path)


def test_the_state_directory_is_split_from_the_script_roots(tmp_path: Path) -> None:
    workspace = tmp_path.resolve() / "workspace"
    workspace.mkdir()
    script = tmp_path.resolve() / "run.js"
    script.write_text("console.log('ok')\n", encoding="utf-8")
    command = f"node {script}"
    state = str(tmp_path.resolve() / ".lanectl")
    expected = ExpectedGrant("a" * 64, ("state-dir-read", "state-dir-write"), state)
    granted = plan(
        workspace,
        command,
        profile_version="workspace-contained-grant-v1",
        grant_identity_hash=expected.identity_hash,
        capabilities=["state-dir-write"],
        read_only_roots=[str(script), state],
    )
    assert workspace_sink._validated_plan(granted, command, workspace, grant=expected) is granted
    for changes in (
        {"capabilities": ["state-dir-write", "unknown"]},
        {"read_only_roots": [state, str(script)]},
        {"read_only_roots": [str(script)]},
    ):
        with pytest.raises(RestrictedPytestError):
            workspace_sink._validated_plan(granted | changes, command, workspace, grant=expected)
