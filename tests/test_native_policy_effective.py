"""Client contract for the native effective-policy composer."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from codex_plugin_scanner.guard import native_policy_effective as client
from codex_plugin_scanner.guard import native_runtime
from codex_plugin_scanner.guard.config import GuardConfig
from codex_plugin_scanner.guard.native_policy_snapshot_constants import NativePolicySnapshotError
from codex_plugin_scanner.guard.native_policy_snapshot_publisher import NativePolicySnapshotPublisher
from codex_plugin_scanner.guard.store import GuardStore


@pytest.fixture(autouse=True)
def _clear_memo() -> None:
    client._MEMO.clear()


_BASE = {"protection_posture": "protected", "security_level": "balanced", "mode": "prompt"}


def _status(*, features: tuple[str, ...] = (client.POLICY_EFFECTIVE_FEATURE,), available: bool = True):
    return SimpleNamespace(
        available=available,
        compatible=True,
        identity=SimpleNamespace(path=Path("/tmp/hol-guard-runtime"), sha256="a" * 64),
        capabilities=SimpleNamespace(features=features),
    )


def _install(monkeypatch: pytest.MonkeyPatch, reply: object, *, status: object | None = None) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_: status or _status())

    def run(
        path: Path, args: tuple[str, ...], *, input_text: str, timeout_seconds: float, output_limit: int
    ) -> str | None:
        assert args == (client.POLICY_EFFECTIVE_COMMAND, "--stdin")
        assert 0 < timeout_seconds <= client.POLICY_EFFECTIVE_TIMEOUT_SECONDS
        request = json.loads(input_text)
        views = client._PUBLISH_VIEW_BYTES if request["op"] == "publish" else 0
        assert output_limit == native_runtime._MAX_RESPONSE_BYTES + views
        seen.append(request)
        return reply if isinstance(reply, str) or reply is None else json.dumps(reply)

    monkeypatch.setattr(native_runtime, "_run_native_process", run)
    return seen


def test_mapping_config_sends_only_known_fields_without_guard_defaults(monkeypatch) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {"default_action": "warn"}})

    result = client.effective_native_policy_v3({**_BASE, "unrelated": object, "risk_actions": {"a": "block"}})

    assert result == {"default_action": "warn"}
    request = seen[0]
    assert request["schema"] == client.POLICY_EFFECTIVE_SCHEMA
    assert request["op"] == "effective"
    assert request["guard_config"] is False
    assert request["configs"] == [{**_BASE, "risk_actions": {"a": "block"}}]


def test_guard_config_sends_loaded_fields_and_requests_defaults(monkeypatch, tmp_path: Path) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {}})
    config = GuardConfig(
        guard_home=tmp_path,
        workspace=None,
        protection_posture="extra_careful",
        protection_posture_explicit=True,
        managed_locked_settings=("security_level",),
        harness_postures={"codex": "watch"},
        risk_actions=None,
    )

    client.effective_native_policy_v3(config)

    request = seen[0]
    assert request["guard_config"] is True
    fields = request["configs"][0]
    assert fields["protection_posture"] == "extra_careful"
    assert fields["protection_posture_explicit"] is True
    assert fields["managed_locked_settings"] == ["security_level"]
    assert fields["harness_postures"] == {"codex": "watch"}
    assert fields["risk_actions"] is None
    # Observed MCP actions are not part of a loaded GuardConfig.
    assert "mcp_tool_actions" not in fields
    assert "guard_home" not in fields


def test_compose_sends_every_config_in_order(monkeypatch) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {"mode": "enforce"}})

    result = client.compose_effective_native_policies(({**_BASE, "mode": "enforce"}, {**_BASE, "mode": "observe"}))

    assert result == {"mode": "enforce"}
    assert seen[0]["op"] == "compose"
    assert [config["mode"] for config in seen[0]["configs"]] == ["enforce", "observe"]
    assert "observed" not in seen[0]


def test_compose_hands_the_stored_mcp_choices_to_the_composer(monkeypatch) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {"mode": "enforce"}})
    observed = {"mcp_tool_actions": {"codex:mcp__server__read": "block"}, "mcp_provider_actions": {}}

    client.compose_effective_native_policies((dict(_BASE),), observed=observed)

    assert seen[0]["observed"] == observed


def test_compose_requires_a_config(monkeypatch) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {}})
    with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_policy_invalid"):
        client.compose_effective_native_policies(())
    assert seen == []


@pytest.mark.parametrize(
    "status",
    [
        _status(available=False),
        _status(features=("resident-protocol-v2",)),
        SimpleNamespace(available=True, compatible=False, identity=None, capabilities=None),
        SimpleNamespace(available=True, compatible=True, identity=None, capabilities=None),
    ],
)
def test_missing_runtime_or_capability_fails_closed(monkeypatch, status) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {}}, status=status)
    with pytest.raises(NativePolicySnapshotError, match="native_policy_effective_unavailable"):
        client.effective_native_policy_v3(_BASE)
    assert seen == []


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        (None, "native_policy_effective_unavailable"),
        ("not json", "native_policy_effective_invalid"),
        ("[]", "native_policy_effective_invalid"),
        ({"ok": True}, "native_policy_effective_invalid"),
        ({"ok": False}, "native_policy_effective_invalid"),
        ({"ok": False, "error": "native_policy_snapshot_policy_invalid"}, "native_policy_snapshot_policy_invalid"),
        ({"ok": False, "error": "native_provider_catalog_hash_invalid"}, "native_provider_catalog_hash_invalid"),
    ],
)
def test_bad_native_replies_raise_the_native_reason(monkeypatch, reply, reason) -> None:
    _install(monkeypatch, reply)
    with pytest.raises(NativePolicySnapshotError, match=reason):
        client.effective_native_policy_v3(_BASE)


def test_unserializable_configuration_is_rejected_before_spawning(monkeypatch) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {}})
    with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_policy_invalid"):
        client.effective_native_policy_v3({**_BASE, "risk_actions": {"a": object()}})
    assert seen == []


def test_same_path_with_a_new_digest_recomputes(monkeypatch: pytest.MonkeyPatch) -> None:
    digests = iter(("a" * 64, "b" * 64))
    policies = iter(
        (
            {"ok": True, "policy": {"default_action": "warn"}},
            {"ok": True, "policy": {"default_action": "block"}},
        )
    )

    def status(**_: object) -> SimpleNamespace:
        return SimpleNamespace(
            available=True,
            compatible=True,
            identity=SimpleNamespace(path=Path("/tmp/hol-guard-runtime"), sha256=next(digests)),
            capabilities=SimpleNamespace(features=(client.POLICY_EFFECTIVE_FEATURE,)),
        )

    def run(_path: Path, _args: tuple[str, ...], *, input_text: str, timeout_seconds: float, output_limit: int) -> str:
        assert input_text
        assert timeout_seconds > 0
        return json.dumps(next(policies))

    monkeypatch.setattr(native_runtime, "native_runtime_status", status)
    monkeypatch.setattr(native_runtime, "_run_native_process", run)

    assert client.effective_native_policy_v3(dict(_BASE)) == {"default_action": "warn"}
    assert client.effective_native_policy_v3(dict(_BASE)) == {"default_action": "block"}


def test_unchanged_request_is_memoized_without_respawning(monkeypatch) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {"default_action": "warn"}})

    first = client.effective_native_policy_v3(dict(_BASE))
    first["default_action"] = "mutated"
    second = client.effective_native_policy_v3(dict(_BASE))

    assert second == {"default_action": "warn"}
    assert len(seen) == 1


def test_expired_caller_deadline_neither_probes_nor_spawns(monkeypatch) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {}})
    monkeypatch.setattr(
        native_runtime, "native_runtime_status", lambda **_: pytest.fail("expired deadline must not probe")
    )

    with pytest.raises(NativePolicySnapshotError, match="native_policy_effective_unavailable"):
        client.effective_native_policy_v3(dict(_BASE), deadline_monotonic=0.0)

    assert seen == []


def test_mixed_loaded_and_mapping_configs_are_rejected(monkeypatch, tmp_path: Path) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {}})

    with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_policy_invalid"):
        client.compose_effective_native_policies((GuardConfig(guard_home=tmp_path, workspace=None), dict(_BASE)))

    assert seen == []


_PUBLISH_STATUS = _status(features=(client.POLICY_EFFECTIVE_FEATURE, client.POLICY_PUBLISH_FEATURE))
_VIEWS = {"blocked_request_mode": "ask", "mcp_relay_harnesses": {"codex": {"config": {}, "hash_config": {}}}}


def test_publish_returns_the_policy_and_the_views_rust_derived(monkeypatch, tmp_path: Path) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {"mode": "enforce"}, "views": _VIEWS}, status=_PUBLISH_STATUS)
    config = GuardConfig(guard_home=tmp_path, workspace=None, blocked_request_mode="ask")

    policy, mode, harnesses = client.compose_native_publication((config,), observed={"mcp_tool_actions": {}})

    assert (policy, mode, harnesses) == ({"mode": "enforce"}, "ask", _VIEWS["mcp_relay_harnesses"])
    request = seen[0]
    assert request["op"] == "publish"
    assert request["guard_config"] is True
    fields = request["configs"][0]
    assert fields["blocked_request_mode"] == "ask"
    assert fields["managed_policy_status"] == config.managed_policy_status
    assert "managed_policy_hash" in fields


def test_publication_requests_watch_stamps_and_a_managed_view_together(monkeypatch, tmp_path: Path) -> None:
    structured = {
        "managed_policy_status": None,
        "managed_policy_hash": None,
        "managed_locked_settings": [],
        "managed_policy": None,
    }
    views = {
        **_VIEWS,
        "publication_settings": {
            "structured_output": structured,
            "watch_ends": {"protection_posture": 100, "harnesses": {"codex": 50}},
        },
    }
    seen = _install(monkeypatch, {"ok": True, "policy": {}, "views": views}, status=_PUBLISH_STATUS)
    config = GuardConfig(
        guard_home=tmp_path,
        workspace=None,
        watch_auto_revert_hours=2,
        watch_entered_at="2024-01-01T00:00:00Z",
    )
    _, _, _, settings = client.compose_native_publication_with_settings((config,))
    assert settings == client.PublicationSettings(structured, (100, {"codex": 50}))
    requested = seen[0]["configs"][0]["publication_settings"]
    assert requested["structured_output"]["managed_policy"] is None
    assert requested["watch"]["auto_revert_hours"] == 2
    assert requested["watch"]["watch_entered_at"] == "2024-01-01T00:00:00Z"


def test_optional_publication_settings_leave_room_for_the_policy(monkeypatch, tmp_path: Path) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {}, "views": _VIEWS}, status=_PUBLISH_STATUS)
    config = GuardConfig(guard_home=tmp_path, workspace=None)
    policy_config = client._config_fields(config)
    config_size = len(json.dumps([policy_config], separators=(",", ":"), default=client._json_default))
    monkeypatch.setattr(client, "_CONFIG_BUDGET_BYTES", config_size)
    monkeypatch.setattr(
        "codex_plugin_scanner.guard.harness_posture.compose_watch_revert_deadlines",
        lambda _: (None, {}),
    )

    _, _, _, settings = client.compose_native_publication_with_settings((config,), observed={})

    assert "publication_settings" not in seen[0]["configs"][0]
    assert settings.watch_ends == (None, {})


@pytest.mark.parametrize("older_peer", [False, True])
def test_publisher_uses_legacy_views_only_when_the_old_reply_omits_settings(
    monkeypatch, tmp_path: Path, older_peer: bool
) -> None:
    views = dict(_VIEWS)
    if not older_peer:
        views["publication_settings"] = {"structured_output": None, "watch_ends": None}
    _install(monkeypatch, {"ok": True, "policy": {}, "views": views}, status=_PUBLISH_STATUS)
    config = GuardConfig(guard_home=tmp_path, workspace=None)
    monkeypatch.setattr("codex_plugin_scanner.guard.config.load_guard_config", lambda *args, **kwargs: config)
    legacy_calls = []

    def legacy_structured(_configs):
        legacy_calls.append("structured")
        return {"managed_policy": None}

    def legacy_watch(_configs):
        legacy_calls.append("watch")
        return 100, {"codex": 50}

    monkeypatch.setattr(
        "codex_plugin_scanner.guard.native_policy_snapshot_direct_lane_structured.uniform_structured_output_view",
        legacy_structured,
    )
    monkeypatch.setattr("codex_plugin_scanner.guard.harness_posture.compose_watch_revert_deadlines", legacy_watch)
    store = cast("GuardStore", SimpleNamespace(guard_home=tmp_path, read_observed_mcp_tool_actions=dict))
    publisher = NativePolicySnapshotPublisher(store=store)
    try:
        assert publisher._compiled_effective_policy() == {}
        assert legacy_calls == (["structured", "watch"] if older_peer else [])
        assert publisher._compiled_structured_output_view == ({"managed_policy": None} if older_peer else None)
        assert publisher._compiled_watch_ends == ((100, {"codex": 50}) if older_peer else None)
    finally:
        publisher.close()


def test_publish_needs_its_own_capability(monkeypatch, tmp_path: Path) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {}, "views": _VIEWS})
    with pytest.raises(NativePolicySnapshotError, match="native_policy_effective_unavailable"):
        client.compose_native_publication((GuardConfig(guard_home=tmp_path, workspace=None),))
    assert seen == []


@pytest.mark.parametrize(
    "views",
    [
        None,
        [],
        {"blocked_request_mode": "ask"},
        {"blocked_request_mode": 1, "mcp_relay_harnesses": {}},
        {"blocked_request_mode": None, "mcp_relay_harnesses": {"codex": []}},
    ],
)
def test_malformed_views_fail_closed(monkeypatch, tmp_path: Path, views: object) -> None:
    _install(monkeypatch, {"ok": True, "policy": {}, "views": views}, status=_PUBLISH_STATUS)
    with pytest.raises(NativePolicySnapshotError, match="native_policy_effective_invalid"):
        client.compose_native_publication((GuardConfig(guard_home=tmp_path, workspace=None),))


def test_publish_refuses_mapping_configs_before_spawning(monkeypatch) -> None:
    seen = _install(monkeypatch, {"ok": True, "policy": {}, "views": _VIEWS}, status=_PUBLISH_STATUS)
    with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_policy_invalid"):
        client.compose_native_publication((dict(_BASE),))
    with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_policy_invalid"):
        client.compose_native_publication(())
    assert seen == []


def _resident(
    monkeypatch: pytest.MonkeyPatch, reply: bytes | None, *, home: Path = Path("/guard-home")
) -> list[dict[str, Any]]:
    from codex_plugin_scanner.guard import native_resident_client

    sent: list[dict[str, Any]] = []

    def request(**kwargs: Any) -> bytes | None:
        assert kwargs["idle_only"] is True
        assert kwargs["guard_home"] == home
        sent.append(json.loads(kwargs["payload"]))
        return reply

    monkeypatch.setattr(native_resident_client, "native_resident_client_request", request)
    return sent


_RESIDENT_STATUS = (
    client.POLICY_EFFECTIVE_FEATURE,
    client.POLICY_PUBLISH_FEATURE,
    client.POLICY_EFFECTIVE_RESIDENT_FEATURE,
)
_PUBLISHED = {
    "ok": True,
    "policy": {"default_action": "warn"},
    "views": {"blocked_request_mode": None, "mcp_relay_harnesses": {}},
}


def test_publication_takes_an_idle_resident_answer_without_spawning(monkeypatch) -> None:
    spawned = _install(monkeypatch, None, status=_status(features=_RESIDENT_STATUS))
    sent = _resident(monkeypatch, json.dumps(_PUBLISHED).encode())

    policy, mode, harnesses = client.compose_native_publication(
        (GuardConfig(guard_home=Path("/guard-home"), workspace=None),), guard_home=Path("/guard-home")
    )

    assert (policy, mode, harnesses) == ({"default_action": "warn"}, None, {})
    assert spawned == []
    assert [envelope["operation"] for envelope in sent] == ["policy_effective"]
    assert sent[0]["request"]["op"] == "publish"


def test_workspace_publication_reads_each_time_and_uses_the_idle_resident(monkeypatch, tmp_path: Path) -> None:
    features = (
        *_RESIDENT_STATUS,
        client.POLICY_WORKSPACE_PUBLICATION_FEATURE,
        client.POLICY_WORKSPACE_PUBLICATION_RESIDENT_FEATURE,
    )
    spawned = _install(monkeypatch, None, status=_status(features=features))
    reply = {
        **_PUBLISHED,
        "views": {**_PUBLISHED["views"], "publication_settings": {"structured_output": None, "watch_ends": None}},
    }
    home = tmp_path / "guard-home"
    workspace = tmp_path / "workspace"
    sent = _resident(monkeypatch, json.dumps(reply).encode(), home=home)
    for _ in range(2):
        assert client.compose_native_workspace_publication(home, (workspace,), observed={}) == (
            {"default_action": "warn"},
            None,
            {},
            client.PublicationSettings(None, None),
        )

    assert spawned == []
    assert [item["request"]["workspace_publication"] for item in sent] == [
        {"guard_home": str(home), "workspaces": [str(workspace)]},
    ] * 2
    assert all(item["request"]["configs"] == [] for item in sent)


def test_workspace_publication_reads_observed_mcp_from_the_bound_store(monkeypatch, tmp_path: Path) -> None:
    features = (client.POLICY_EFFECTIVE_FEATURE, client.POLICY_WORKSPACE_MCP_PUBLICATION_FEATURE)
    reply = {
        **_PUBLISHED,
        "views": {**_PUBLISHED["views"], "publication_settings": {"structured_output": None, "watch_ends": None}},
    }
    seen = _install(monkeypatch, reply, status=_status(features=features))
    store = cast("GuardStore", SimpleNamespace(guard_home=tmp_path, path=tmp_path / "guard.db"))
    publisher = NativePolicySnapshotPublisher(store=store)
    try:
        assert publisher._compiled_effective_policy() == {"default_action": "warn"}
    finally:
        publisher.close()
    assert len(seen) == 1
    assert "observed" not in seen[0]
    assert seen[0]["workspace_publication"] == {
        "guard_home": str(tmp_path),
        "workspaces": [],
        "read_mcp_store": True,
    }


def test_workspace_mcp_publication_defers_only_for_store_schema_setup(monkeypatch, tmp_path: Path) -> None:
    features = (client.POLICY_EFFECTIVE_FEATURE, client.POLICY_WORKSPACE_MCP_PUBLICATION_FEATURE)
    _install(
        monkeypatch,
        {"ok": False, "error": "native_policy_snapshot_mcp_store_schema_required"},
        status=_status(features=features),
    )
    assert client.compose_native_workspace_publication(tmp_path, (), observed=None) is None

    error = "native_policy_snapshot_policy_unavailable"
    _install(monkeypatch, {"ok": False, "error": error}, status=_status(features=features))
    with pytest.raises(NativePolicySnapshotError, match=error):
        client.compose_native_workspace_publication(tmp_path, (), observed=None)


@pytest.mark.parametrize(
    "reply",
    [None, b'{"error":"native_request_schema_unsupported"}', b"not json", b'{"ok":true,"policy":{}}'],
)
def test_publication_spawns_when_the_resident_cannot_answer(monkeypatch, reply: bytes | None) -> None:
    spawned = _install(monkeypatch, _PUBLISHED, status=_status(features=_RESIDENT_STATUS))
    _resident(monkeypatch, reply)

    policy, _mode, _harnesses = client.compose_native_publication(
        (GuardConfig(guard_home=Path("/guard-home"), workspace=None),), guard_home=Path("/guard-home")
    )

    assert policy == {"default_action": "warn"}
    assert [request["op"] for request in spawned] == ["publish"]


def test_resident_is_not_asked_without_its_feature_or_a_guard_home(monkeypatch) -> None:
    spawned = _install(
        monkeypatch,
        _PUBLISHED,
        status=_status(features=(client.POLICY_EFFECTIVE_FEATURE, client.POLICY_PUBLISH_FEATURE)),
    )
    sent = _resident(monkeypatch, json.dumps(_PUBLISHED).encode())
    client.compose_native_publication(
        (GuardConfig(guard_home=Path("/guard-home"), workspace=None),), guard_home=Path("/guard-home")
    )
    client._MEMO.clear()
    _install(monkeypatch, _PUBLISHED, status=_status(features=_RESIDENT_STATUS))
    client.compose_native_publication((GuardConfig(guard_home=Path("/guard-home"), workspace=None),))

    assert sent == []
    assert len(spawned) == 1


def test_a_failed_resident_composition_is_reported_like_the_command(monkeypatch) -> None:
    _install(monkeypatch, None, status=_status(features=_RESIDENT_STATUS))
    _resident(monkeypatch, b'{"ok":false,"error":"native_policy_snapshot_policy_invalid"}')

    with pytest.raises(NativePolicySnapshotError, match="native_policy_snapshot_policy_invalid"):
        client.compose_native_publication(
            (GuardConfig(guard_home=Path("/guard-home"), workspace=None),), guard_home=Path("/guard-home")
        )


def test_snapshot_effective_policy_takes_an_idle_resident_answer(monkeypatch) -> None:
    spawned = _install(monkeypatch, None, status=_status(features=_RESIDENT_STATUS))
    sent = _resident(monkeypatch, json.dumps({"ok": True, "policy": {"default_action": "warn"}}).encode())

    policy = client.effective_native_policy_v3(dict(_BASE), guard_home=Path("/guard-home"))

    assert policy == {"default_action": "warn"}
    assert spawned == []
    assert [envelope["operation"] for envelope in sent] == ["policy_effective"]
    assert sent[0]["request"]["op"] == "effective"


def test_snapshot_ignores_an_idle_resident_with_a_different_runtime_digest(monkeypatch, tmp_path: Path) -> None:
    old_runtime = _status(features=_RESIDENT_STATUS)
    new_runtime = _status(features=_RESIDENT_STATUS)
    new_runtime.identity.sha256 = "b" * 64
    spawned = _install(monkeypatch, {"ok": True, "policy": {"default_action": "warn"}})
    sent = _resident(monkeypatch, b'{"ok":true,"policy":{"default_action":"allow"}}')
    statuses = iter((old_runtime, new_runtime))
    monkeypatch.setattr(native_runtime, "native_runtime_status", lambda **_kwargs: next(statuses))

    result = client.effective_native_policy_v3(dict(_BASE), guard_home=tmp_path)

    assert result == {"default_action": "warn"}
    assert sent == []
    assert len(spawned) == 1
