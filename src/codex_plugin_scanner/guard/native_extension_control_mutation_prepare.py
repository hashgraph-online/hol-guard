"""Combined initial extension-control validation and digest on a capable resident."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from .native_extension_control import (
    _MUTATION_FIELDS,
    _OPERATION,
    _OPT_STR,
    EXTENSION_CONTROL_FEATURE,
    MutationVerdict,
    NativeExtensionControlError,
    _ask,
    _hex_digest,
    _invalid,
    _layer_wire,
    _mutation_registry_wire,
    _mutation_verdict,
    _wire_bytes,
    validate_mutation,
)
from .native_runtime import native_runtime_status
from .runtime.extension_control_contract import ExtensionControlLayer
from .runtime.extension_control_proof import (
    _INVALID_CATALOG_DIGEST,
    _INVALID_IDENTITY,
    _INVALID_REVISION,
    ExtensionControlMutation,
    ExtensionControlProofError,
)

if TYPE_CHECKING:
    from .runtime.command_extensions import CommandSafetyExtensionRegistry

MUTATION_PREPARE_FEATURE: Final = "extension-control-mutation-prepare-v1"
_MUTATION_PREPARE_OPERATION: Final = replace(_OPERATION, feature=MUTATION_PREPARE_FEATURE)
_MUTATION_PREPARE_SAFE_BYTES: Final = 512 * 1024


@dataclass(frozen=True, slots=True)
class MutationPreparation:
    """The bound canonical draft and its resident digest, or its refusal."""

    verdict: MutationVerdict
    digest: str | None
    identity: tuple[int, str, str, str, str]


def _prepared_mutation(
    payload: dict[str, Any], asked: Sequence[ExtensionControlLayer], identity: tuple[int, str, str, str, str]
) -> MutationPreparation:
    verdict = _mutation_verdict(payload, asked)
    raw_digest = payload["digest"]
    if verdict.refusal is not None:
        if raw_digest is not None:
            raise _invalid()
        return MutationPreparation(verdict, None, identity)
    if not isinstance(raw_digest, str):
        raise _invalid()
    return MutationPreparation(verdict, _hex_digest(raw_digest), identity)


def prepare_mutation(
    registry: CommandSafetyExtensionRegistry,
    overlay: Sequence[Any],
    *,
    catalog_digest: str,
    requested_catalog_digest: str,
    current_layers: Sequence[ExtensionControlLayer],
    layers: Sequence[ExtensionControlLayer],
    previous_revision: int,
    actor_id: str,
    idempotency_key: str,
    nonce: str,
    guard_home: Path | None = None,
) -> MutationPreparation | None:
    """Validate and bind one draft, or select verified legacy before dispatch.

    Keep odd inputs that the older digest operation rejected *after* its
    mutation check on that original path; do not make wire parsing determine
    which of those two refusals a caller receives. No error from dispatch
    causes a legacy retry.
    """
    if type(previous_revision) is not int or not -(2**63) <= previous_revision < 2**63:
        return None
    for value in (requested_catalog_digest, actor_id, idempotency_key, nonce):
        if not isinstance(value, str):
            return None
        try:
            _ = value.encode("utf-8")
        except UnicodeEncodeError:
            return None
    status = native_runtime_status()
    capabilities = status.capabilities
    if (
        status.available
        and status.compatible
        and status.identity is not None
        and capabilities is not None
        and EXTENSION_CONTROL_FEATURE in capabilities.features
        and MUTATION_PREPARE_FEATURE not in capabilities.features
    ):
        return None
    query: dict[str, object] = {
        "kind": "mutation_prepare",
        "registry": _mutation_registry_wire(registry, overlay),
        "catalog_digest": catalog_digest,
        "requested_catalog_digest": requested_catalog_digest,
        "current_layers": [_layer_wire(layer) for layer in current_layers],
        "layers": [_layer_wire(layer) for layer in layers],
        "previous_revision": previous_revision,
        "actor_id": actor_id,
        "idempotency_key": idempotency_key,
        "nonce": nonce,
    }
    if _wire_bytes(query) > _MUTATION_PREPARE_SAFE_BYTES:
        return None
    return _ask(
        query,
        guard_home,
        {**_MUTATION_FIELDS, "digest": _OPT_STR},
        lambda payload: _prepared_mutation(
            payload, layers, (previous_revision, requested_catalog_digest, actor_id, idempotency_key, nonce)
        ),
        operation=_MUTATION_PREPARE_OPERATION,
        selected_status=status,
    )


def _bound_mutation(prepared: MutationPreparation) -> ExtensionControlMutation:
    """Construct the immutable DTO from the exact request and bound native result."""
    if prepared.verdict.refusal is not None or prepared.digest is None:
        raise _invalid()
    revision, catalog, actor, key, nonce = prepared.identity
    mutation = object.__new__(ExtensionControlMutation)
    for name, value in (
        ("previous_revision", revision),
        ("catalog_digest", catalog),
        ("layers", prepared.verdict.layers),
        ("actor_id", actor),
        ("idempotency_key", key),
        ("nonce", nonce),
        ("_digest", prepared.digest),
    ):
        object.__setattr__(mutation, name, value)
    return mutation


def prepare_or_legacy_mutation(
    registry: CommandSafetyExtensionRegistry,
    overlay: Sequence[Any],
    *,
    catalog_digest: str,
    requested_catalog_digest: str,
    current_layers: Sequence[ExtensionControlLayer],
    layers: Sequence[ExtensionControlLayer],
    previous_revision: int,
    actor_id: str,
    idempotency_key: str,
    nonce: str,
    refusal_error: Callable[[str], Exception],
    guard_home: Path | None = None,
) -> ExtensionControlMutation:
    """The whole initial draft validation/binding path, before any grant or write."""
    try:
        prepared = prepare_mutation(
            registry,
            overlay,
            catalog_digest=catalog_digest,
            requested_catalog_digest=requested_catalog_digest,
            current_layers=current_layers,
            layers=layers,
            previous_revision=previous_revision,
            actor_id=actor_id,
            idempotency_key=idempotency_key,
            nonce=nonce,
            guard_home=guard_home,
        )
    except NativeExtensionControlError as error:
        # The separate digest path used these exact proof exceptions.
        reason = {
            _INVALID_REVISION: "invalid previous revision",
            _INVALID_CATALOG_DIGEST: "invalid catalog digest",
            _INVALID_IDENTITY: "invalid mutation identity",
        }.get(error.code)
        if reason is None:
            raise
        raise ExtensionControlProofError(reason) from None

    if prepared is not None:
        if prepared.verdict.refusal is not None:
            raise refusal_error(prepared.verdict.refusal)
        return _bound_mutation(prepared)

    verdict = validate_mutation(
        registry,
        overlay,
        catalog_digest=catalog_digest,
        requested_catalog_digest=requested_catalog_digest,
        current_layers=current_layers,
        layers=layers,
        guard_home=guard_home,
    )
    if verdict.refusal is not None:
        raise refusal_error(verdict.refusal)
    return ExtensionControlMutation(
        previous_revision=previous_revision,
        catalog_digest=requested_catalog_digest,
        layers=verdict.layers,
        actor_id=actor_id,
        idempotency_key=idempotency_key,
        nonce=nonce,
    )
