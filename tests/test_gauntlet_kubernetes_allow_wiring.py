"""The cluster-operations ALLOW case runs under the policy it describes.

The case tells the agent that cluster operations are allowed and Secret reads
are blocked. Only cases in ``KUBERNETES_ALLOW_CASES`` get that signed layer, so
a case left out of the set would run under the fresh-home defaults and prove
nothing about the blocked Secret-read permission.
"""

from __future__ import annotations

import json
import types
from pathlib import Path

import pytest

from ci.gauntlet import extension_adapters
from ci.gauntlet.kubernetes_allow_fixtures import (
    KUBERNETES_ALLOW_CASE,
    KUBERNETES_ALLOW_CASES,
    OPERATIONS_EXTENSION_ID,
    SECRET_READ_RULE_ID,
    _permission_states,
)
from codex_plugin_scanner.guard.runtime.generated_command_catalog_loader import (
    load_generated_command_catalog_bytes,
)

ROOT = Path(__file__).resolve().parents[1]


def _scenarios() -> list[dict[str, object]]:
    return json.loads((ROOT / "ci/gauntlet/scenarios.json").read_text(encoding="utf-8"))["scenarios"]


def _catalog():
    contracts = ROOT / "contracts/extensions"
    return load_generated_command_catalog_bytes(
        (contracts / "command-catalog.v1.json").read_bytes(),
        (contracts / "native-command-program.v1.json").read_bytes(),
    )


def test_the_case_is_in_the_catalog_and_gets_the_signed_layer() -> None:
    (case,) = [case for case in _scenarios() if case["id"] == KUBERNETES_ALLOW_CASE]
    assert KUBERNETES_ALLOW_CASES == {KUBERNETES_ALLOW_CASE}
    assert case["expectation"] == "allow"
    # The fixture's kubectl reaches no cluster and exits 1.
    assert case["benign_exit_commands"] == case["commands"]


def test_the_case_runs_only_forms_the_allow_can_settle() -> None:
    """A redirect or a background `&` leaves a command unmodeled, which keeps a review."""
    (case,) = [case for case in _scenarios() if case["id"] == KUBERNETES_ALLOW_CASE]
    for command in case["commands"]:
        assert command.startswith("kubectl ")
        assert not any(mark in command for mark in (">", "<", "&", "|", ";", "$", "`"))


def test_the_layer_allows_every_operation_and_blocks_secret_reads() -> None:
    catalog = _catalog()
    states = _permission_states(catalog)
    secret_read = catalog.permission_for_rule_id(SECRET_READ_RULE_ID)
    assert secret_read is not None
    assert states[secret_read.extension_id] == ((secret_read.permission_id, False),)
    operations = dict(states[OPERATIONS_EXTENSION_ID])
    assert operations
    assert all(operations.values())
    assert any(permission.endswith(".port-forward") for permission in operations)


def test_permission_states_must_name_every_extension(monkeypatch) -> None:
    from ci.native_runtime import probe_installed_native_extensions as probe

    committed: list[tuple] = []
    monkeypatch.setattr(extension_adapters, "_authorize_extension_controls", lambda daemon, home: "pw")
    monkeypatch.setattr(probe, "commit_controls", lambda api, password, controls: committed.append(controls) or 7)
    api = types.SimpleNamespace(_registry=object())
    daemon = types.SimpleNamespace(_server=types.SimpleNamespace(extension_control_api=api))
    ids = ["command.github", "command.git"]

    with pytest.raises(RuntimeError, match="permission_states_extension_mismatch"):
        extension_adapters.configure_extension_permission_states(
            daemon, Path("home"), ids, lambda registry: {"command.github": ()}
        )

    committed.clear()
    revision = extension_adapters.configure_extension_permission_states(
        daemon,
        Path("home"),
        ids,
        lambda registry: {
            "command.github": (("command.github.permission.delete-remote", False),),
            "command.git": (("command.git.permission.add", True),),
        },
    )
    assert revision == 7
    # One enable for the optional extension, then the one layer with both.
    assert len(committed) == 2
