from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from codex_plugin_scanner.guard import native_extension_control as old
from codex_plugin_scanner.guard import native_extension_control_mutation_prepare as bridge
from codex_plugin_scanner.guard.runtime.extension_control_contract import ControlLayerKind, ControlTargetKind
from codex_plugin_scanner.guard.runtime.extension_control_proof import (
    ExtensionControlMutation,
    ExtensionControlProofError,
)
from tests.native_extension_control_support import (
    DIGEST,
    EXTENSION,
    bound_reply,
    make_disabled,
    make_layer,
    resident_answers,
)
from tests.test_native_extension_control_mutation import _registry

pytestmark = pytest.mark.native_route_unpinned
ALIAS = "command.legacy-git"
DRAFT = (make_layer(ControlLayerKind.LOCAL_ADMIN, make_disabled(ControlTargetKind.EXTENSION, ALIAS)),)
CANONICAL = (make_layer(ControlLayerKind.LOCAL_ADMIN, make_disabled(ControlTargetKind.EXTENSION, EXTENSION)),)
HASH = "3" * 64


def _status(current=True, available=True):
    return SimpleNamespace(
        available=available,
        compatible=available,
        identity=object() if available else None,
        capabilities=SimpleNamespace(
            features=(old.EXTENSION_CONTROL_FEATURE, bridge.MUTATION_PREPARE_FEATURE)
            if current
            else (old.EXTENSION_CONTROL_FEATURE,)
        ),
    )


def _ask(**overrides):
    arguments = dict(
        catalog_digest=DIGEST,
        requested_catalog_digest=DIGEST,
        current_layers=(),
        layers=DRAFT,
        previous_revision=3,
        actor_id="fixture-actor",
        idempotency_key="fixture-key",
        nonce="fixture-nonce",
        refusal_error=lambda reason: ValueError(reason),
    )
    arguments.update(overrides)
    return bridge.prepare_or_legacy_mutation(_registry(), (), **arguments)


def test_current_prepares_one_bound_canonical_draft_and_replace_redigests(monkeypatch):
    monkeypatch.setattr(bridge, "native_runtime_status", lambda: _status())

    def answer(request):
        if request["query"]["kind"] == "mutation_digest":
            return bound_reply(request, {"kind": "mutation_digest", "digest": "4" * 64})
        return bound_reply(
            request,
            {
                "kind": "mutation_prepare",
                "refusal": None,
                "layers": [old._layer_wire(layer) for layer in CANONICAL],
                "digest": HASH,
            },
        )

    requests = resident_answers(monkeypatch, answer)
    mutation = _ask()
    assert isinstance(mutation, ExtensionControlMutation) and mutation.layers == CANONICAL
    assert mutation.canonical_digest == HASH and mutation.previous_revision == 3
    assert [r["query"]["kind"] for r in requests] == ["mutation_prepare"]
    rebound = replace(mutation, layers=())
    assert rebound.canonical_digest == "4" * 64
    assert [r["query"]["kind"] for r in requests] == ["mutation_prepare", "mutation_digest"]


def test_verified_old_uses_exact_original_two_operations(monkeypatch):
    monkeypatch.setattr(bridge, "native_runtime_status", lambda: _status(False))

    def answer(request):
        if request["query"]["kind"] == "mutation_validate":
            return bound_reply(
                request,
                {
                    "kind": "mutation_validate",
                    "refusal": None,
                    "layers": [old._layer_wire(layer) for layer in CANONICAL],
                },
            )
        return bound_reply(request, {"kind": "mutation_digest", "digest": HASH})

    requests = resident_answers(monkeypatch, answer)
    assert _ask().canonical_digest == HASH
    assert [r["query"]["kind"] for r in requests] == ["mutation_validate", "mutation_digest"]


@pytest.mark.parametrize(
    "reply_body",
    [
        {"kind": "mutation_prepare", "refusal": None, "layers": [], "digest": HASH},
        {"kind": "mutation_prepare", "refusal": None, "layers": [old._layer_wire(CANONICAL[0])], "digest": None},
        {"kind": "mutation_prepare", "refusal": "unknown_extension", "layers": [], "digest": HASH},
        {
            "kind": "mutation_prepare",
            "refusal": None,
            "layers": [old._layer_wire(CANONICAL[0])],
            "digest": "not-a-digest",
        },
    ],
)
def test_invalid_combined_reply_never_retries(monkeypatch, reply_body):
    monkeypatch.setattr(bridge, "native_runtime_status", lambda: _status())
    requests = resident_answers(monkeypatch, lambda request: bound_reply(request, reply_body))
    with pytest.raises(old.NativeExtensionControlError):
        _ask()
    assert [r["query"]["kind"] for r in requests] == ["mutation_prepare"]


def test_combined_draft_refusal_wins_invalid_revision(monkeypatch):
    monkeypatch.setattr(bridge, "native_runtime_status", lambda: _status())
    requests = resident_answers(
        monkeypatch,
        lambda request: bound_reply(
            request, {"kind": "mutation_prepare", "refusal": "unknown_extension", "layers": [], "digest": None}
        ),
    )
    with pytest.raises(ValueError, match="unknown_extension"):
        _ask(previous_revision=-1)
    assert len(requests) == 1


def test_combined_digest_refusal_is_original_proof_error(monkeypatch):
    monkeypatch.setattr(bridge, "native_runtime_status", lambda: _status())
    requests = resident_answers(
        monkeypatch,
        lambda request: bound_reply(
            request, {}, status="error", code="native_extension_control_invalid_revision", payload=None
        ),
    )
    with pytest.raises(ExtensionControlProofError, match="invalid previous revision"):
        _ask(previous_revision=-1)
    assert len(requests) == 1


def test_unavailable_runtime_never_uses_old_operations(monkeypatch):
    monkeypatch.setattr(bridge, "native_runtime_status", lambda: _status(available=False))
    requests = resident_answers(monkeypatch, lambda request: None)
    with pytest.raises(old.NativeExtensionControlError):
        _ask()
    assert [r["query"]["kind"] for r in requests] == ["mutation_prepare"]


def test_out_of_range_revision_keeps_original_pre_digest_refusal_order(monkeypatch):
    monkeypatch.setattr(bridge, "native_runtime_status", lambda: _status())
    requests = resident_answers(
        monkeypatch,
        lambda request: bound_reply(
            request, {"kind": "mutation_validate", "refusal": "unknown_extension", "layers": []}
        ),
    )
    with pytest.raises(ValueError, match="unknown_extension"):
        _ask(previous_revision=2**80)
    assert [r["query"]["kind"] for r in requests] == ["mutation_validate"]


def exercise_real_prepare_and_proof(tmp_path, monkeypatch, *, expected_current):
    """Real selected native operations and real synthetic one-shot approval grant."""
    from codex_plugin_scanner.guard.approval_gate import ApprovalGateError, ApprovalGateInput, update_settings
    from codex_plugin_scanner.guard.extension_controls.extension_control_semantic_preview import (
        build_extension_control_semantic_preview,
    )
    from codex_plugin_scanner.guard.native_runtime import native_runtime_status
    from codex_plugin_scanner.guard.runtime.command_extensions import (
        BUILT_IN_COMMAND_EXTENSION_REGISTRY,
        CommandSafetyExtensionRegistry,
    )
    from codex_plugin_scanner.guard.runtime.extension_control_contract import (
        CONTROL_SCHEMA_VERSION,
        ControlState,
        ControlTarget,
        ExtensionControl,
        ExtensionControlLayer,
    )
    from codex_plugin_scanner.guard.runtime.extension_control_proof import (
        consume_extension_control_proof,
        issue_extension_control_proof,
    )

    status = native_runtime_status()
    assert status.available and status.compatible and status.identity is not None
    assert status.capabilities is not None and old.EXTENSION_CONTROL_FEATURE in status.capabilities.features
    assert (bridge.MUTATION_PREPARE_FEATURE in status.capabilities.features) == expected_current
    first = next(extension for extension in BUILT_IN_COMMAND_EXTENSION_REGISTRY.extensions if not extension.required)
    alias = "command.synthetic-legacy-alias"
    registry = CommandSafetyExtensionRegistry(
        (
            replace(first, aliases=(alias,)),
            *(item for item in BUILT_IN_COMMAND_EXTENSION_REGISTRY.extensions if item != first),
        )
    )
    draft = ExtensionControlLayer(
        CONTROL_SCHEMA_VERSION,
        ControlLayerKind.LOCAL_ADMIN,
        registry.catalog_digest,
        False,
        (ExtensionControl(ControlTarget(ControlTargetKind.EXTENSION, alias), ControlState.DISABLED),),
    )
    home = tmp_path / "guard-home"
    arguments = dict(
        catalog_digest=registry.catalog_digest,
        requested_catalog_digest=registry.catalog_digest,
        current_layers=(),
        layers=(draft,),
        previous_revision=0,
        actor_id="fixture-actor",
        idempotency_key="fixture-key",
        nonce="fixture-nonce",
        refusal_error=lambda reason: ValueError(reason),
        guard_home=home,
    )
    # Baseline uses the original real native operations, not a stubbed verdict.
    verdict = old.validate_mutation(
        registry,
        (),
        catalog_digest=registry.catalog_digest,
        requested_catalog_digest=registry.catalog_digest,
        current_layers=(),
        layers=(draft,),
        guard_home=home,
    )
    assert verdict.refusal is None and verdict.layers[0].controls[0].target.target_id == first.extension_id
    expected_digest = old.mutation_digest(
        previous_revision=0,
        catalog_digest=registry.catalog_digest,
        layers=verdict.layers,
        actor_id="fixture-actor",
        idempotency_key="fixture-key",
        nonce="fixture-nonce",
        guard_home=home,
    )
    expected_preview = build_extension_control_semantic_preview(registry, (), verdict.layers, guard_home=home)
    calls = []
    real = bridge._ask

    def observe(query, *args, **kwargs):
        calls.append(query["kind"])
        return real(query, *args, **kwargs)

    monkeypatch.setattr(bridge, "_ask", observe)
    mutation = bridge.prepare_or_legacy_mutation(registry, (), **arguments)
    assert mutation.layers == verdict.layers and mutation.canonical_digest == expected_digest
    assert calls == (["mutation_prepare"] if expected_current else [])
    assert build_extension_control_semantic_preview(registry, (), mutation.layers, guard_home=home) == expected_preview

    # Native draft preparation cannot mint or consume authority. The real
    # approval gate remains required, bound and one-shot after both routes.
    password = "synthetic fixture password only"
    update_settings(
        home, {"enabled": True, "new_password": password, "confirm_password": password, "cooldown_seconds": 0}
    )
    proof = issue_extension_control_proof(
        home, mutation, approval_gate_input=ApprovalGateInput(password=password), session_nonce="fixture-session"
    )
    with pytest.raises(ExtensionControlProofError, match="does not match"):
        consume_extension_control_proof(home, proof, replace(mutation, nonce="changed"))
    consume_extension_control_proof(home, proof, mutation)
    with pytest.raises(ApprovalGateError):
        consume_extension_control_proof(home, proof, mutation)


def test_real_current_prepare_and_proof(native_hook_force, tmp_path, monkeypatch):
    exercise_real_prepare_and_proof(tmp_path, monkeypatch, expected_current=True)
