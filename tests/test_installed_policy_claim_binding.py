"""Installed current/prior proof of versioned claim-source snapshot ownership."""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import codex_plugin_scanner
from codex_plugin_scanner.guard import native_store_policy
from codex_plugin_scanner.guard.native_guard_store import POLICY_CLAIM_BINDING_FEATURE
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
        os.environ.get("HOL_GUARD_TEST_USE_INSTALLED") != "1", reason="requires isolated candidate wheel"
    ),
    pytest.mark.usefixtures("native_hook_force"),
    pytest.mark.native_route_unpinned,
]

_PREVIOUS_SOURCE = "6da3cd22aa1d7bc0b2e8f20adedcea2c3c3355ce"
_NOW = "2026-12-23T00:00:00Z"


def test_installed_claim_source_binding_selects_real_current_or_pinned_prior(tmp_path, monkeypatch):
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    assert sys.prefix != sys.base_prefix and package.is_relative_to(Path(sys.prefix).resolve())
    wheel = Path(os.environ["HOL_GUARD_MCP_INSTALLED_WHEEL"]).resolve()
    with ZipFile(wheel) as archive:
        for filename in ("guard/native_store_policy.py", "guard/native_guard_store.py", "guard/store_policy.py"):
            assert (package / filename).read_bytes() == archive.read(f"codex_plugin_scanner/{filename}")
        manifest = json.loads(archive.read("codex_plugin_scanner/_native/runtime-manifest.json"))
    status = native_runtime_status()
    assert status.available and status.compatible and status.identity and status.capabilities
    assert status.identity.path == Path(os.environ["HOL_GUARD_NATIVE_BINARY"]).resolve(strict=True)
    kind = os.environ["HOL_GUARD_MCP_RUNTIME_KIND"]
    if kind == "current":
        assert status.identity.sha256 == manifest["runtime_sha256"]
        assert status.capabilities.build_sha == manifest["source_sha"]
        assert POLICY_CLAIM_BINDING_FEATURE in status.capabilities.features
    else:
        assert kind == "previous" and status.capabilities.build_sha == _PREVIOUS_SOURCE
        prior, _ = _manifest_for_bundled_identity(status.identity, expected_package_version="3.62.0")
        assert prior is not None and prior.source_sha == _PREVIOUS_SOURCE
        assert POLICY_CLAIM_BINDING_FEATURE not in status.capabilities.features

    home = tmp_path / "guard"
    store = GuardStore(home, prime_policy_integrity=False, allow_system_keyring=False)
    vault = EncryptedFileSecretStore(home)
    store._policy_integrity_secret_store = vault
    verifier = home / NATIVE_RUNTIME_STATE_DIRECTORY / NATIVE_POLICY_VERIFIER_KEY_NAME
    decision = {"source": "policy-bundle"}
    try:
        with store._connect() as connection:
            for key in native_store_policy.BUNDLE_STATE_KEYS[:-1]:
                connection.execute(
                    "insert or replace into sync_state(state_key,payload_json,updated_at) values (?,?,?)",
                    (key, json.dumps({"synthetic": key}, ensure_ascii=False), _NOW),
                )
            connection.execute(
                "insert or replace into sync_state(state_key,payload_json,updated_at) values (?,?,?)",
                ("oauth_local_credentials", '{"workspace_id":"synthetic-workspace"}', _NOW),
            )
            connection.execute("delete from guard_devices")

        # A cold home must use the old non-provisioning read even under the
        # current runtime. No policy master or verifier may be created.
        assert not verifier.exists() and vault.get_secret(store._policy_integrity_key_ref) is None
        assert not native_store_policy.native_claim_binding_available(store)
        old = store._claim_integrity_evidence([decision], _NOW)
        assert not verifier.exists() and vault.get_secret(store._policy_integrity_key_ref) is None
        assert old["evidence_binding"]["sync_state_sha256"]["policy_bundle_acceptance_checkpoint"] is None
        assert old["evidence_binding"]["cloud_workspace_id"] == "synthetic-workspace"
        assert "device" not in old["evidence_binding"]

        vault.set_secret(store._policy_integrity_key_ref, base64.urlsafe_b64encode(bytes(range(32))).decode("ascii"))
        provision_native_verifier_key_for_store(store)
        assert verifier.is_file()
        assert native_store_policy.native_claim_binding_available(store) is (kind == "current")
        calls = []
        original = store._native_store_call

        def trace(method, args, **kwargs):
            calls.append(method)
            return original(method, args, **kwargs)

        def forbid_key(*, create):
            raise AssertionError(f"bundle binding got the policy master: {create}")

        monkeypatch.setattr(store, "_native_store_call", trace)
        monkeypatch.setattr(store, "_policy_integrity_secret_material", forbid_key)
        assert store._claim_integrity_evidence([decision], _NOW) == old
        assert calls.count("policy_claim_bundle_binding") == int(kind == "current")

        # Mutate one exact source without changing its timestamp; both paths
        # must now bind changed bytes so the write-lock claim checks reject the
        # pre-mutation capture. No grant is exercised in this transport test.
        with store._connect() as connection:
            connection.execute("update sync_state set payload_json=payload_json || ' ' where state_key='policy_bundle'")
        updated = store._claim_integrity_evidence([decision], _NOW)
        assert (
            updated["evidence_binding"]["sync_state_sha256"]["policy_bundle"]
            != (old["evidence_binding"]["sync_state_sha256"]["policy_bundle"])
        )
        assert calls.count("policy_claim_bundle_binding") == 2 * int(kind == "current")
    finally:
        close_native_residents(home)
