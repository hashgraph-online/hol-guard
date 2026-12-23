"""Bound oversized policy bundle reads, including compatibility selection."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping

import pytest

from codex_plugin_scanner.guard import store_policy_trust_bundle_pages as pages
from codex_plugin_scanner.guard import store_policy_trust_rows as trust
from codex_plugin_scanner.guard.native_guard_store import NativeGuardStoreUnavailable


def _stamp(raw: bytes, role: str = "current") -> dict[str, object]:
    return {
        "bundle": role,
        "updated_at": "2026-12-20T00:00:00Z",
        "bytes": len(raw),
        "sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
    }


def _raw(marker: str = "x") -> bytes:
    return json.dumps({"rules": marker * (pages._INLINE_BYTES + 1) + "😀"}, ensure_ascii=False).encode("utf-8")


class Store(trust.StorePolicyTrustRowsMixin):
    def __init__(self, raw: bytes):
        self.raw = raw
        self.last_good = raw.replace(b"x", b"z")
        self.calls: list[tuple[str, Mapping[str, object]]] = []
        self.legacy_calls: list[str] = []
        self.change_after_page = False
        self.restore_after_page = False
        self.original = raw
        self.bad_reply: str | None = None

    def get_sync_payload(self, key: str):
        self.legacy_calls.append(key)
        return json.loads(self.last_good if key.endswith("last_good") else self.raw)

    def _native_store_call(self, method: str, args: Mapping[str, object], **_kwargs: object):
        self.calls.append((method, dict(args)))
        raw = self.last_good if args.get("bundle") == "last_good" else self.raw
        if method in {"policy_bundle_trust_rows", "policy_bundle_trust_rows_paged"}:
            stamp = _stamp(raw, str(args.get("bundle", "current")))
            if args.get("keys_only"):
                return {"policy_bundle_deferred": False, "policy_bundle_keyring": {"keys": []}}
            return {"policy_bundle_deferred": True, "policy_bundle_stamp": stamp, "policy_bundle_keyring": {"keys": []}}
        assert method == "policy_bundle_trust_page"
        stamp = args["stamp"]
        if len(raw) != stamp["bytes"]:
            return {"changed": True}
        offset = int(args["offset"])
        page = raw[offset : offset + pages._PAGE_BYTES]
        if self.change_after_page:
            self.change_after_page = False
            self.raw = self.raw.replace(b"x", b"z")
        elif self.restore_after_page:
            self.restore_after_page = False
            self.raw = self.original
        if self.bad_reply == "changed":
            return {"changed": 1}
        if self.bad_reply == "digest":
            page = b"?" + page[1:]
        return {
            "changed": False,
            "stamp": stamp,
            "offset": offset,
            "next_offset": offset + len(page) + (1 if self.bad_reply == "offset" else 0),
            "page_b64": base64.b64encode(page).decode("ascii"),
        }


def test_complete_current_and_last_good_bundle_reads_use_only_native_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "bundle_pages_available", lambda: True)
    store = Store(_raw())
    assert store.policy_bundle_trust_rows().policy_bundle == json.loads(store.raw)
    assert store.policy_bundle_trust_rows(last_good=True).policy_bundle == json.loads(store.last_good)
    assert store.legacy_calls == []
    assert any(method == "policy_bundle_trust_page" for method, _args in store.calls)
    store.calls.clear()
    assert store.policy_bundle_trust_rows(keys_only=True).policy_bundle is None
    assert store.calls == [("policy_bundle_trust_rows", {"keys_only": True})]


def test_same_length_same_time_replacement_retries_a_complete_snapshot(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "bundle_pages_available", lambda: True)
    store = Store(_raw())
    old = _stamp(store.raw)
    store.change_after_page = True
    rows = store.policy_bundle_trust_rows()
    new = _stamp(store.raw)
    assert old["bytes"] == new["bytes"] and old["updated_at"] == new["updated_at"]
    assert old["sha256"] != new["sha256"]
    assert rows.policy_bundle == json.loads(store.raw)
    assert store.legacy_calls == []
    assert [method for method, _args in store.calls].count("policy_bundle_trust_rows_paged") == 4


@pytest.mark.parametrize("bad_reply", ["changed", "digest", "offset"])
def test_invalid_native_pages_never_fall_back(monkeypatch: pytest.MonkeyPatch, bad_reply: str) -> None:
    monkeypatch.setattr(trust, "bundle_pages_available", lambda: True)
    store = Store(_raw())
    store.bad_reply = bad_reply
    with pytest.raises(NativeGuardStoreUnavailable, match="native_guard_store_policy_bundle_page_unbound"):
        store.policy_bundle_trust_rows()
    assert store.legacy_calls == []


def test_exact_malformed_bundle_stays_absent_after_confirming_snapshot(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "bundle_pages_available", lambda: True)
    store = Store(b"{" + b"x" * (pages._INLINE_BYTES + 1))
    assert store.policy_bundle_trust_rows().policy_bundle is None
    assert store.legacy_calls == []
    assert [method for method, _args in store.calls].count("policy_bundle_trust_rows_paged") == 2


def test_previous_capability_absence_selects_existing_compatibility_lane(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "bundle_pages_available", lambda: False)
    store = Store(_raw())
    assert store.policy_bundle_trust_rows(last_good=True).policy_bundle == json.loads(store.last_good)
    assert store.legacy_calls == ["policy_bundle_last_good"]
    assert [method for method, _args in store.calls] == ["policy_bundle_trust_rows", "policy_bundle_trust_rows"]


def test_same_stamp_aba_rejects_unbound_assembly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "bundle_pages_available", lambda: True)
    store = Store(_raw())
    store.change_after_page = store.restore_after_page = True
    with pytest.raises(NativeGuardStoreUnavailable, match="native_guard_store_policy_bundle_page_unbound"):
        store.policy_bundle_trust_rows()
    assert store.raw == store.original and store.legacy_calls == []


def test_maximum_compact_astral_bundle_uses_bounded_ascii_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "bundle_pages_available", lambda: True)
    # Exact 3 MiB of compact JSON characters, persisted as the real writer's
    # default ASCII-escaped JSON (including the additional separator space).
    limit = 3 * 1024 * 1024
    value = {"rules": "😀" * (limit - len('{"rules":""}'))}
    assert len(json.dumps(value, ensure_ascii=False, separators=(",", ":"))) == limit
    raw = json.dumps(value, allow_nan=False).encode("ascii")
    assert 3 * 1024 * 1024 < len(raw) <= pages._MAX_STORED_BYTES
    store = Store(raw)
    assert store.policy_bundle_trust_rows().policy_bundle == value
    calls = [method for method, _args in store.calls]
    assert calls.count("policy_bundle_trust_page") == 72
    assert calls.count("policy_bundle_trust_rows_paged") == 2 and not store.legacy_calls


@pytest.mark.parametrize("size", [pages._INLINE_BYTES, pages._MAX_STORED_BYTES + 1])
def test_unsupported_stamp_length_is_rejected_before_page_dispatch(size: int) -> None:
    store = Store(_raw())
    stamp = _stamp(store.raw)
    stamp["bytes"] = size
    with pytest.raises(NativeGuardStoreUnavailable, match="native_guard_store_policy_bundle_page_unbound"):
        pages.read_deferred_bundle(store, "current", stamp)
    assert not store.calls and not store.legacy_calls


def test_malformed_timestamp_is_a_typed_native_outage() -> None:
    store = Store(_raw())
    stamp = _stamp(store.raw)
    stamp["updated_at"] = "\ud800"
    with pytest.raises(NativeGuardStoreUnavailable) as raised:
        pages.read_deferred_bundle(store, "current", stamp)
    assert raised.value.reason == "native_guard_store_policy_bundle_page_unbound"
    assert not store.calls and not store.legacy_calls


def test_unbound_page_remains_retryable_in_policy_sync(monkeypatch: pytest.MonkeyPatch) -> None:
    from codex_plugin_scanner.guard.native_policy_bundle import NATIVE_UNAVAILABLE_REJECTION
    from codex_plugin_scanner.guard.routes import policy_sync_call

    monkeypatch.setattr(trust, "bundle_pages_available", lambda: True)
    store = Store(_raw())
    store.bad_reply = "digest"
    # _validated_bundle converts only native outage/unstable snapshots into
    # retryable 503s, and must not reach signed-bundle admission or activation.
    with pytest.raises(policy_sync_call._RejectedError) as raised:
        policy_sync_call._validated_bundle(store, {}, {})
    assert raised.value.reply["status"] == 503
    assert raised.value.reply["body"]["error"] == NATIVE_UNAVAILABLE_REJECTION
    assert not store.legacy_calls


def test_a_legacy_shaped_success_on_versioned_read_never_downgrades(monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(_raw())
    calls = []

    def unexpected_legacy_shape(method, args):
        calls.append(method)
        return {
            "policy_bundle_deferred": True,
            "policy_bundle_stamp": {"bytes": 2 * 1024 * 1024, "updated_at": "2026-12-20T00:00:00Z"},
        }

    monkeypatch.setattr(trust, "bundle_pages_available", lambda: True)
    monkeypatch.setattr(store, "_native_store_call", unexpected_legacy_shape)
    with pytest.raises(NativeGuardStoreUnavailable):
        store.policy_bundle_trust_rows()
    assert calls == ["policy_bundle_trust_rows_paged"]
    assert not store.legacy_calls
