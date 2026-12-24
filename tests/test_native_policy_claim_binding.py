"""Claim binding capability/transport selection before any secret or write."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_guard_store, native_store_policy, store_connection_scope, store_policy
from codex_plugin_scanner.guard.native_policy_presence import PolicyRowPresence
from codex_plugin_scanner.guard.store_policy import StorePolicyMixin

_NOW = "2026-12-23T00:00:00Z"


class Host:
    guard_home = Path("/synthetic-guard-home")

    def __init__(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(
            "create table sync_state(state_key text primary key, payload_json text not null);"
            "create table guard_devices(device_key text primary key, installation_id text not null, "
            "device_label text not null);"
            "insert into sync_state values ('policy_bundle', '{\"r\":1}');"
            "insert into guard_devices values ('local-device', 'install-1', 'device-1');"
        )
        self.calls = []
        self.active = False
        self.answer = native_store_policy.claim_evidence_binding(
            self.connection, bundle=True, cloud_workspace_id="workspace-1"
        )

    @contextmanager
    def _connect(self):
        self.calls.append("sqlite")
        self.active = True
        try:
            yield self.connection
        finally:
            self.active = False

    def _cloud_workspace_id_from_connection(self, connection):
        assert connection is self.connection and self.active
        return "workspace-1"

    def _native_store_call(self, method, args):
        assert not self.active
        self.calls.append((method, args))
        return self.answer

    def _policy_integrity_secret_material(self, *, create):
        self.calls.append(("key", create))
        return None, None

    def _refresh_policy_integrity_state(self, connection, **kwargs):
        assert self.active and connection is self.connection
        self.calls.append(("refresh", kwargs["create_key"]))
        return {}


@pytest.mark.parametrize(
    ("current", "scoped", "prepared", "expected", "prerequisite"),
    [
        (True, False, True, True, [False]),
        (True, False, False, False, [False]),
        (False, False, True, False, []),
        (True, True, True, False, []),
    ],
)
def test_claim_binding_uses_explicit_capability_and_never_provisions(
    monkeypatch, current, scoped, prepared, expected, prerequisite
):
    host = Host()
    features = {native_guard_store.GUARD_STORE_FEATURE, "resident-protocol-v2"}
    if current:
        features.add(native_guard_store.POLICY_CLAIM_BINDING_FEATURE)
    monkeypatch.setattr(store_connection_scope, "owns_scope", lambda _store: scoped)
    monkeypatch.setattr(
        native_store_policy,
        "native_runtime_status",
        lambda: SimpleNamespace(
            available=True, compatible=True, identity=object(), capabilities=SimpleNamespace(features=features)
        ),
    )
    calls = []

    def ready(_home, *, store, provision):
        assert store is host
        calls.append(provision)
        return prepared

    monkeypatch.setattr(native_store_policy, "ensure_resident_prerequisite", ready)
    try:
        assert native_store_policy.native_claim_binding_available(host) is expected
        assert calls == prerequisite
        assert host.calls == (["sqlite"] if expected else [])
    finally:
        host.connection.close()


def test_explicit_claim_native_and_legacy_source_binding_match(monkeypatch):
    host = Host()
    decisions = [{"source": "policy-bundle"}]
    try:
        monkeypatch.setattr(native_store_policy, "native_claim_binding_available", lambda _store: False)
        old = StorePolicyMixin._claim_integrity_evidence(host, decisions, _NOW)
        assert host.calls == ["sqlite"]
        host.calls.clear()
        monkeypatch.setattr(native_store_policy, "native_claim_binding_available", lambda _store: True)
        new = StorePolicyMixin._claim_integrity_evidence(host, decisions, _NOW)
        assert new == old
        assert host.calls == [("policy_claim_bundle_binding", {})]
        host.calls.clear()
        host.answer = {"sync_state_sha256": {}}
        with pytest.raises(native_store_policy.NativePolicyClaimBindingUnavailable):
            StorePolicyMixin._claim_integrity_evidence(host, decisions, _NOW)
        assert host.calls == [("policy_claim_bundle_binding", {})]
    finally:
        host.connection.close()


@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        ("native_guard_store_busy", "native_guard_store_busy"),
        ("deadline", "native_guard_store_policy_claim_binding_deadline"),
    ],
)
def test_selected_binding_busy_or_deadline_refuses_explicit_claim_without_fallback(monkeypatch, failure, reason):
    class ClaimHost(Host, StorePolicyMixin):
        path = Path("/synthetic-guard-home/guard.db")

    host = ClaimHost()
    monkeypatch.setattr(native_store_policy, "native_claim_binding_available", lambda _store: True)

    def refused(method, args):
        host.calls.append((method, args))
        assert method == "policy_claim_bundle_binding"
        if failure == "deadline":
            # Exercise the actual transport's pre-send deadline check.
            monkeypatch.setattr(native_guard_store.time, "monotonic", lambda: 100.0)
            monkeypatch.setattr(native_guard_store, "ensure_resident_prerequisite", lambda *a, **k: True)
            monkeypatch.setattr(native_guard_store, "_resident_request", lambda **k: pytest.fail("expired dispatch"))
            return native_guard_store.native_guard_store_call(
                store_path=host.path,
                guard_home=host.guard_home,
                source="default",
                method=method,
                args=args,
                deadline_monotonic=99.0,
            )
        native_guard_store._raise_for_code(failure, None)

    monkeypatch.setattr(host, "_native_store_call", refused)
    monkeypatch.setattr(
        store_policy, "native_claim_approval_reuse_decisions", lambda **_: pytest.fail("claim dispatched")
    )
    try:
        with pytest.raises(native_store_policy.NativePolicyClaimBindingUnavailable) as caught:
            native_store_policy.native_claim_bundle_binding(host)
        assert caught.value.reason == reason
        assert host.calls == [("policy_claim_bundle_binding", {})]
        host.calls.clear()
        assert host.claim_approval_reuse_decisions([{"source": "policy-bundle"}], now=_NOW) is False
        assert host.calls == [("policy_claim_bundle_binding", {})]
    finally:
        host.connection.close()


def test_selected_binding_other_database_errors_keep_their_diagnostic(monkeypatch):
    host = Host()

    def refused(*_args):
        native_guard_store._raise_for_code("native_guard_store_sqlite_io", None)

    monkeypatch.setattr(host, "_native_store_call", refused)
    try:
        with pytest.raises(sqlite3.OperationalError, match="disk I/O error") as caught:
            native_store_policy.native_claim_bundle_binding(host)
        assert not isinstance(caught.value, native_store_policy.NativePolicyClaimBindingUnavailable)
    finally:
        host.connection.close()


def test_local_lookup_keeps_binding_inside_refresh_connection(monkeypatch):
    host = Host()
    monkeypatch.setattr(
        store_policy,
        "policy_row_presence",
        lambda _store: PolicyRowPresence(
            local_policy=True, remote_policy=True, local_once=False, policy_bundle=True, any_saved=True
        ),
    )

    def no_native(_store):
        raise AssertionError("active local refresh cannot use the separate snapshot")

    monkeypatch.setattr(store_policy, "native_claim_binding_available", no_native)
    original = store_policy.claim_evidence_binding

    def same_connection(connection, **kwargs):
        assert host.active and host.connection is connection
        host.calls.append("bound")
        return original(connection, **kwargs)

    monkeypatch.setattr(store_policy, "claim_evidence_binding", same_connection)
    try:
        StorePolicyMixin.policy_lookup_evidence(host, now=_NOW, claim_binding=True)
        assert host.calls[:3] == ["sqlite", ("refresh", True), "bound"]
    finally:
        host.connection.close()


def test_claim_binding_transport_disables_provisioning_and_requires_exact_feature(monkeypatch):
    seen = {}
    monkeypatch.setattr(native_guard_store.time, "monotonic", lambda: 100.0)

    def ready(_home, **kwargs):
        seen.update(kwargs)
        return True

    def request(**kwargs):
        seen.update(kwargs)
        return None

    monkeypatch.setattr(native_guard_store, "ensure_resident_prerequisite", ready)
    monkeypatch.setattr(native_guard_store, "native_runtime_status", lambda: SimpleNamespace(identity=None))
    monkeypatch.setattr(native_guard_store, "_resident_request", request)
    with pytest.raises(native_guard_store.NativeGuardStoreUnavailable):
        native_guard_store.native_guard_store_call(
            store_path=Path("/synthetic-guard-home/guard.db"),
            guard_home=Path("/synthetic-guard-home"),
            source="default",
            method="policy_claim_bundle_binding",
            args={},
            deadline_monotonic=103.0,
        )
    assert seen["provision"] is False
    assert seen["required_feature"] == native_guard_store.POLICY_CLAIM_BINDING_FEATURE


def test_claim_budget_reads_only_fixed_counts_and_widths_and_preserves_astral_bundle(monkeypatch):
    host = Host()
    try:
        # Exactly the existing 3 MiB compact-character envelope, expanded by
        # the actual JSON writer to its ASCII-escaped stored representation.
        value = {"rules": "😀" * (3 * 1024 * 1024 - len('{"rules":""}'))}
        raw = json.dumps(value, allow_nan=False)
        assert 35 * 1024 * 1024 < len(raw) < native_store_policy._CLAIM_SOURCE_ROW_BYTES
        host.connection.execute("update sync_state set payload_json=? where state_key='policy_bundle'", (raw,))
        host.connection.execute(
            "insert into sync_state values ('oauth_local_credentials', ?)",
            ('{"workspace_id":"workspace-1","refresh_token":"synthetic-not-for-binding"}',),
        )
        # An unrelated oversized row is outside the six fixed source keys.
        host.connection.execute(
            "insert into sync_state values ('other', cast(zeroblob(?) as text))",
            (native_store_policy._CLAIM_SOURCE_ROW_BYTES + 1,),
        )
        permitted = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
        host.connection.set_authorizer(
            lambda action, *_args: sqlite3.SQLITE_OK if action in permitted else sqlite3.SQLITE_DENY
        )
        assert native_store_policy._claim_binding_budget_supported(host)
        host.connection.set_authorizer(None)
        host.connection.execute("delete from sync_state where state_key='other'")
        del raw, value
        host.connection.execute(
            "update sync_state set payload_json=cast(zeroblob(?) as text) where state_key='policy_bundle'",
            (native_store_policy._CLAIM_SOURCE_ROW_BYTES + 1,),
        )
        monkeypatch.setattr(
            native_store_policy,
            "native_runtime_status",
            lambda: SimpleNamespace(
                available=True,
                compatible=True,
                identity=object(),
                capabilities=SimpleNamespace(
                    features={
                        native_guard_store.GUARD_STORE_FEATURE,
                        "resident-protocol-v2",
                        native_guard_store.POLICY_CLAIM_BINDING_FEATURE,
                    }
                ),
            ),
        )
        monkeypatch.setattr(
            native_store_policy, "ensure_resident_prerequisite", lambda *_args, **kwargs: kwargs["provision"] is False
        )
        host.calls.clear()
        # Oversize is selected as compatibility before any native dispatch.
        binding = native_store_policy.claim_integrity_evidence(host, [{"source": "policy-bundle"}], _NOW)
        expected = hashlib.sha256()
        for _ in range(48):
            expected.update(bytes(1024 * 1024))
        expected.update(b"\x00")
        assert binding["evidence_binding"]["sync_state_sha256"]["policy_bundle"] == expected.hexdigest()
        assert host.calls == ["sqlite", "sqlite"]
        assert "synthetic-not-for-binding" not in str(binding)
    finally:
        host.connection.close()


def test_claim_binding_reply_size_counts_json_escaping_and_rejects_no_raw_authority():
    host = Host()
    try:
        host.answer = {**host.answer, "cloud_workspace_id": "\x00" * 100_000}
        with pytest.raises(native_store_policy.NativePolicyClaimBindingUnavailable) as raised:
            native_store_policy.native_claim_bundle_binding(host)
        assert raised.value.reason == "native_guard_store_policy_claim_binding_limit"
        host.answer = {**host.answer, "refresh_token": "synthetic-not-for-binding"}
        with pytest.raises(native_store_policy.NativePolicyClaimBindingUnavailable):
            native_store_policy.native_claim_bundle_binding(host)
    finally:
        host.connection.close()


@pytest.mark.parametrize("text", ["é", "漢", "😀"])
def test_claim_binding_size_checks_actual_ascii_escaped_claim_wire(text):
    host = Host()
    try:
        small = {**host.answer, "device": {"installation_id": "install-1", "device_label": text}}
        host.answer = small
        assert native_store_policy.native_claim_bundle_binding(host) == small
        oversized = {**small, "device": {"installation_id": "install-1", "device_label": text * 90_000}}
        assert len(json.dumps(oversized, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) < (
            native_store_policy._CLAIM_MAX_BYTES
        )
        assert len(json.dumps(oversized).encode("utf-8")) > native_store_policy._CLAIM_MAX_BYTES
        host.answer = oversized
        with pytest.raises(native_store_policy.NativePolicyClaimBindingUnavailable) as caught:
            native_store_policy.native_claim_bundle_binding(host)
        assert caught.value.reason == "native_guard_store_policy_claim_binding_limit"
        assert host.calls == [("policy_claim_bundle_binding", {}), ("policy_claim_bundle_binding", {})]
    finally:
        host.connection.close()


def test_claim_budget_rejects_aggregate_width_and_device_width_before_dispatch(monkeypatch):
    host = Host()
    try:
        monkeypatch.setattr(native_store_policy, "_CLAIM_SOURCE_ROW_BYTES", 64)
        monkeypatch.setattr(native_store_policy, "_CLAIM_SOURCE_TOTAL_BYTES", 96)
        host.connection.execute("update sync_state set payload_json=? where state_key='policy_bundle'", ("x" * 64,))
        host.connection.execute("insert into sync_state values ('policy_bundle_keyring', ?)", ("y" * 33,))
        assert not native_store_policy._claim_binding_budget_supported(host)
        host.connection.execute(
            "update sync_state set payload_json=? where state_key='policy_bundle_keyring'", ("y" * 32,)
        )
        assert native_store_policy._claim_binding_budget_supported(host)
        monkeypatch.setattr(native_store_policy, "_CLAIM_MAX_BYTES", 16)
        host.connection.execute("update guard_devices set installation_id='a', device_label=?", ("b" * 16,))
        assert not native_store_policy._claim_binding_budget_supported(host)
        host.connection.execute("update guard_devices set device_label=?", ("b" * 15,))
        assert native_store_policy._claim_binding_budget_supported(host)
        assert not any(isinstance(call, tuple) for call in host.calls)
    finally:
        host.connection.close()
