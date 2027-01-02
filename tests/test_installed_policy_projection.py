"""Installed current/prior runtime proof for the policy decision display adapter.

Only the synthetic rows and backend key are fixtures. The store, signing,
verification, source-context owner, capability probe, projection plan/project
and reply digest binding all use the installed runtime. No network calls.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from zipfile import ZipFile

import codex_plugin_scanner
import pytest
from codex_plugin_scanner.guard import store_policy_projection as projection
from codex_plugin_scanner.guard.native_guard_store import POLICY_PROJECTION_FEATURE, NativeGuardStoreUnavailable
from codex_plugin_scanner.guard.native_policy_integrity_rows import PolicyRowSignItem, native_sign_policy_rows
from codex_plugin_scanner.guard.native_policy_snapshot_constants import (
    NATIVE_POLICY_VERIFIER_KEY_NAME,
    NATIVE_RUNTIME_STATE_DIRECTORY,
)
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import provision_native_verifier_key_for_store
from codex_plugin_scanner.guard.native_resident_client import close_native_residents
from codex_plugin_scanner.guard.native_runtime import _manifest_for_bundled_identity, native_runtime_status
from codex_plugin_scanner.guard.store import EncryptedFileSecretStore, GuardStore

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires the isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
]

_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
_MASTER = bytes(range(32))
_NOW = "2026-12-20T12:00:00Z"
_SIGNED_AT = "2026-12-20T12:00:01Z"
_HASH = "sha256:" + "a" * 64
_PROJECTION_METHODS = (projection._PLAN, projection._PROJECT)


def _installed_kind() -> str:
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        for filename in (
            "guard/store_policy_projection.py",
            "guard/store_policy_projection_budget.py",
            "guard/store_policy_integrity_runtime.py",
            "guard/native_guard_store.py",
        ):
            assert (package / filename).read_bytes() == archive.read(f"codex_plugin_scanner/{filename}")
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    # The forced runtime must be the explicit CI binary, not an available
    # bundled replacement selected after a failed or stale prior probe.
    assert status.identity.path == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    kind = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"]
    if kind == "current":
        assert status.identity.sha256 == manifest["runtime_sha256"]
        assert status.capabilities.build_sha == manifest["source_sha"]
        assert POLICY_PROJECTION_FEATURE in status.capabilities.features
    else:
        assert kind == "previous" and status.capabilities.build_sha == _PREVIOUS_SOURCE
        previous, _ = _manifest_for_bundled_identity(status.identity, expected_package_version="3.62.0")
        assert previous is not None and previous.source_sha == _PREVIOUS_SOURCE
        assert POLICY_PROJECTION_FEATURE not in status.capabilities.features
    return kind


def _store(home: Path) -> tuple[GuardStore, EncryptedFileSecretStore]:
    # The fixture controls only the storage backend, not the getter, key
    # creation lifecycle or native read methods. Avoid OS keychain UI.
    store = GuardStore(home, prime_policy_integrity=False, allow_system_keyring=False)
    vault = EncryptedFileSecretStore(home)
    store._policy_integrity_secret_store = vault
    return store, vault


def _seed(store: GuardStore, vault: EncryptedFileSecretStore) -> None:
    vault.set_secret(store._policy_integrity_key_ref, base64.urlsafe_b64encode(_MASTER).decode("ascii"))
    assert store._store_policy_integrity_control_state(
        {"version": 1, "generation": 3, "pending_generation": None, "cutover_complete": True}
    )
    provision_native_verifier_key_for_store(store)
    key, key_id = store._policy_integrity_secret_material(create=False)
    assert key == _MASTER and key_id

    # All rows are synthetic. Sign the two local rows through the actual
    # resident, then modify exactly one signed field on one row afterwards.
    with store._connect() as connection:
        connection.execute(
            """insert into policy_decisions
            (decision_id,harness,scope,artifact_id,artifact_hash,action,reason,source,updated_at,policy_document_id)
            values (1,'codex','artifact','codex:project:projection-valid',?,'allow','approved in review',
                    'local',?,'synthetic-document'),
                   (2,'codex','artifact','codex:project:projection-tampered','other-hash','allow',
                    'approved in review','local',?,null),
                   (3,'claude-code','artifact','remote-display','remote-hash','allow','remote display',
                    'policy-bundle',?,'remote-document'),
                   (4,'codex','artifact','unsigned-display','unsigned-hash','allow','unsigned display',
                    'local',?,null)""",
            (_HASH, _NOW, _SIGNED_AT, "2026-12-20T12:00:02Z", "2026-12-20T12:00:03Z"),
        )
        connection.execute(
            """insert into policy_decisions
            (decision_id,harness,scope,artifact_id,action,source,updated_at,expires_at)
            values (5,'codex','artifact','hidden-gate','allow','approval-gate',?,'2099-01-01T00:00:00Z')""",
            (_NOW,),
        )
        rows = [
            dict(row)
            for row in connection.execute(
                "select * from policy_decisions where decision_id in (1,2) order by decision_id"
            )
        ]
    signatures = native_sign_policy_rows(
        guard_home=store.guard_home,
        items=[PolicyRowSignItem(row, 3, _SIGNED_AT) for row in rows],
        key=key,
        key_id=key_id,
    )
    with store._connect() as connection:
        for row, signature in zip(rows, signatures, strict=True):
            connection.execute(
                """update policy_decisions set integrity_version=?,integrity_generation=?,payload_hash=?,
                   payload_mac=?,integrity_key_id=?,signed_at=? where decision_id=?""",
                (
                    signature["integrity_version"],
                    signature["integrity_generation"],
                    signature["payload_hash"],
                    signature["payload_mac"],
                    signature["integrity_key_id"],
                    signature["signed_at"],
                    row["decision_id"],
                ),
            )
        connection.execute("update policy_decisions set reason='changed after signing' where decision_id=2")
        connection.execute(
            """insert into runtime_receipts
            (receipt_id,harness,artifact_id,artifact_hash,policy_decision,capabilities_summary,
             changed_capabilities_json,provenance_summary,artifact_name,source_scope,timestamp)
            values ('projection-fixture-receipt','codex','codex:project:projection-valid',?,'allow',
                    'Package install via pnpm','[]','fixture receipt','pnpm install','~/fixture/project',?)""",
            (_HASH, _SIGNED_AT),
        )


def _view(store: GuardStore) -> dict[str, Any]:
    return {
        "list": store.list_policy_decisions(),
        "codex": store.list_policy_decisions("codex"),
        "remote": store.list_policy_decisions("claude-code"),
        "gets": [store.get_policy_decision(item) for item in (1, 2, 3, 4, 5, 999)],
    }


def test_installed_policy_projection_is_exact_and_negotiates_previous_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kind = _installed_kind()
    store, vault = _store(tmp_path / "policy-projection")
    try:
        _seed(store, vault)
        # Read back the same actual rows through untouched compatibility and
        # negotiated paths. Never fake a positive capability or native reply.
        assert projection.projection_available(store) is (kind == "current")
        calls: list[str] = []
        creation_requests: list[bool] = []
        master_writes: list[bool] = []
        original_call = store._native_store_call
        original_material = store._policy_integrity_secret_material
        original_write = vault.set_secret

        def traced_call(method: str, args: Mapping[str, object], **kwargs: Any):
            calls.append(method)
            return original_call(method, args, **kwargs)

        def traced_material(*, create: bool):
            creation_requests.append(create)
            return original_material(create=create)

        def traced_write(secret_id: str, value: str) -> None:
            if secret_id == store._policy_integrity_key_ref:
                master_writes.append(True)
            original_write(secret_id, value)

        monkeypatch.setattr(store, "_native_store_call", traced_call)
        monkeypatch.setattr(store, "_policy_integrity_secret_material", traced_material)
        monkeypatch.setattr(vault, "set_secret", traced_write)
        key_before = vault.get_secret(store._policy_integrity_key_ref)
        control_before = store._read_policy_integrity_control_state_uncached(strict=True)
        with monkeypatch.context() as legacy:
            # Force only selection of the compatibility lane; it still
            # verifies signatures and contexts using the selected real runtime.
            legacy.setattr(projection, "projection_available", lambda _store: False)
            expected = _view(store)
        assert not any(method in _PROJECTION_METHODS for method in calls)
        calls.clear()
        actual = _view(store)
        assert actual == expected
        rows = {row["decision_id"]: row for row in actual["list"]}
        assert set(rows) == {1, 2, 3, 4}
        assert rows[1]["integrity_status"] == "valid"
        assert rows[2]["integrity_status"] == "tampered"
        assert rows[4]["integrity_status"] == "missing_integrity"
        assert not any(name.startswith("integrity_") for name in rows[3])
        assert rows[1]["policy_document_id"] == "synthetic-document"
        assert rows[1]["source_receipt_id"] == "projection-fixture-receipt"
        assert rows[1]["remembered_command"] == "pnpm install"
        assert rows[1]["remembered_context"] == "Package install via pnpm"
        assert rows[1]["workspace_label"] == "project"
        assert "policy_document_id" not in actual["gets"][0]
        assert actual["gets"][-2:] == [None, None]
        assert not master_writes and vault.get_secret(store._policy_integrity_key_ref) == key_before
        assert store._read_policy_integrity_control_state_uncached(strict=True) == control_before
        if kind == "current":
            assert calls.count(projection._PROJECT) == 9
            assert calls.count(projection._PLAN) == 17
            assert "policy_source_contexts" not in calls
        else:
            assert not any(method in _PROJECTION_METHODS for method in calls)
            assert "policy_source_contexts" in calls

        calls.clear()
        creation_requests.clear()
        assert store.list_policy_decisions("claude-code") == actual["remote"]
        assert creation_requests == [] and not master_writes
        if kind == "current":
            assert calls == [projection._PLAN, projection._PROJECT]
        else:
            assert calls == ["policy_source_contexts"]

        if kind == "current":
            # Make the bound marker stale only after the real plan has
            # returned. The real native project must refuse. The adapter must
            # not retry the refresh or switch to compatibility SQL.
            calls.clear()
            original_refresh = store._refresh_policy_integrity_state
            refreshes: list[bool] = []

            def traced_refresh(*args, **kwargs):
                refreshes.append(kwargs["create_key"])
                return original_refresh(*args, **kwargs)

            def stale_call(method: str, args: Mapping[str, object], **kwargs: Any):
                if method == projection._PROJECT:
                    with store._connect() as connection:
                        connection.execute(
                            "update sync_state set payload_json=payload_json || ' ' where state_key='policy_integrity'"
                        )
                return traced_call(method, args, **kwargs)

            monkeypatch.setattr(store, "_refresh_policy_integrity_state", traced_refresh)
            monkeypatch.setattr(store, "_native_store_call", stale_call)
            with pytest.raises(NativeGuardStoreUnavailable) as raised:
                store.get_policy_decision(1)
            assert raised.value.reason == "native_guard_store_policy_projection_stale"
            assert refreshes == [False]
            assert calls == [projection._PLAN, projection._PLAN, projection._PROJECT]
            assert not master_writes
    finally:
        close_native_residents(store.guard_home)


def test_installed_cold_get_never_mints_policy_master(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _installed_kind()
    store, vault = _store(tmp_path / "cold-policy-projection")
    try:
        verifier = store.guard_home / NATIVE_RUNTIME_STATE_DIRECTORY / NATIVE_POLICY_VERIFIER_KEY_NAME
        assert not verifier.exists() and vault.get_secret(store._policy_integrity_key_ref) is None
        assert not projection.projection_available(store)
        original = store._policy_integrity_secret_material
        calls: list[bool] = []

        def material(*, create: bool):
            calls.append(create)
            return original(create=create)

        monkeypatch.setattr(store, "_policy_integrity_secret_material", material)
        assert store.get_policy_decision(999) is None
        assert calls and not any(calls)
        assert not verifier.exists() and vault.get_secret(store._policy_integrity_key_ref) is None
    finally:
        close_native_residents(store.guard_home)


def test_installed_workspace_policy_publication_without_retired_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codex_plugin_scanner.guard import native_policy_effective as client
    from codex_plugin_scanner.guard import native_runtime

    kind = _installed_kind()
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    path = "guard/native_policy_effective.py"
    with ZipFile(Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve()) as archive:
        assert (package / path).read_bytes() == archive.read(f"codex_plugin_scanner/{path}")
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    for obsolete in ("compose_effective_native_policies", "compose_native_publication", "_compose_publication"):
        assert not hasattr(client, obsolete)

    selected = native_runtime_status()
    assert selected.identity is not None and selected.capabilities is not None
    features = set(selected.capabilities.features)
    has_workspace = {client.POLICY_EFFECTIVE_FEATURE, client.POLICY_WORKSPACE_PUBLICATION_FEATURE} <= features
    if kind == "current":
        assert has_workspace

    # The exact same synthetic inputs as test_watch_revert_deadline_compose.
    # No keyring, store, launch, real workspace or policy mutation is involved.
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (tmp_path / "config.toml").write_text(
        "watch_auto_revert_hours = 1\n"
        "[harness_postures]\ncodex = 'watch'\ncursor = 'protected'\n"
        "[harness_watch_entered_at]\ncodex = '2026-09-30T23:30:00Z'\ncursor = '2026-10-01T00:00:00Z'\n"
    )
    (workspace / ".hol-guard.toml").write_text("[harness_postures]\ncursor = 'watch'\n")
    helper_paths = []
    real_helper = native_runtime.native_bundled_helper_status

    def helper(**kwargs):
        result = real_helper(**kwargs)
        assert result.available and result.compatible and result.identity and result.manifest
        assert result.identity.sha256 == result.manifest.runtime_sha256 == manifest["runtime_sha256"]
        assert result.manifest.source_sha == manifest["source_sha"]
        helper_paths.append(result.identity.path)
        return result

    native_calls = []
    real_run = native_runtime._run_native_process

    def observe(executable, args, **kwargs):
        if args == (client.POLICY_EFFECTIVE_COMMAND, "--stdin"):
            request = json.loads(kwargs["input_text"])
            native_calls.append((Path(executable).resolve(), request))
        return real_run(executable, args, **kwargs)

    monkeypatch.setattr(native_runtime, "native_bundled_helper_status", helper)
    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    result = client.compose_native_workspace_publication(tmp_path, (workspace,), observed={})
    assert result is not None
    assert result[0]["harness_postures"] == {"codex": "watch", "cursor": "protected"}
    assert result[3].watch_ends == (None, {"codex": 1_790_814_600_000_000})
    assert len(native_calls) == 1
    called_path, request = native_calls[0]
    assert request["op"] == "publish" and request["configs"] == [] and request["observed"] == {}
    assert request["workspace_publication"] == {"guard_home": str(tmp_path), "workspaces": [str(workspace)]}
    if has_workspace:
        assert not helper_paths and called_path == selected.identity.path
    else:
        assert kind == "previous" and len(helper_paths) == 1
        assert called_path == helper_paths[0].resolve() and called_path != selected.identity.path
    assert native_runtime_status().identity == selected.identity


def test_native_policy_display_current_or_prior(monkeypatch: pytest.MonkeyPatch) -> None:
    import time

    from codex_plugin_scanner.guard import native_policy_display as display
    from codex_plugin_scanner.guard import native_runtime
    from codex_plugin_scanner.guard import policy_delivery_status as delivery

    from tests.test_native_policy_display import historical

    kind = _installed_kind()
    selection = native_runtime_status()
    assert selection.identity is not None
    selected = selection.identity
    helper = native_runtime.native_bundled_helper_status(deadline_monotonic=time.monotonic() + 10)
    assert helper.manifest is not None and helper.identity is not None
    expected = selected if kind == "current" else helper.identity
    with ZipFile(Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"])) as archive:
        assert "codex_plugin_scanner/guard/policy_delivery_status_legacy.py" not in archive.namelist()
        assert Path(display.__file__).read_bytes() == archive.read(
            "codex_plugin_scanner/guard/native_policy_display.py"
        )

    calls = []
    original = native_runtime._run_native_process

    def observe(path, args, **kwargs):
        if args == ("policy-passive-display", "--stdin"):
            assert Path(path).resolve() == expected.path.resolve()
            calls.append(json.loads(kwargs["input_text"])["operation"])
        return original(path, args, **kwargs)

    monkeypatch.setattr(native_runtime, "_run_native_process", observe)
    row = historical()[3]
    facts = {"local": delivery._frame_local(row["local"]), "delivery": delivery._frame_delivery(row["delivery"])}
    assert display.project_display("report", facts) == row["expected"]
    assert calls == ["report"]
    assert native_runtime_status().identity == selected
