"""Scenario resolution fixtures for the Rust-owned extension-control resolver.

Only test callers need the batch scenario client. Its wire construction,
bounds and strict response interpretation are unchanged; use the live
resident transport for both scenario fixtures and production operations.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, Final

from codex_plugin_scanner.guard.native_extension_control import (
    _MAX_BATCH_BYTES,
    _ask,
    _failures,
    _invalid,
    _layer_wire,
    _registry_wire,
    _shape,
    _strings,
    _too_large,
    _wire_bytes,
)
from codex_plugin_scanner.guard.runtime.extension_control_contract import (
    ControlResolverFailure,
    ControlSurface,
    ExtensionControlLayer,
    ResolverFailureCode,
)
from codex_plugin_scanner.guard.runtime.extension_control_limits import MAX_CONTROL_LAYERS

if TYPE_CHECKING:
    from codex_plugin_scanner.guard.runtime.command_extensions import CommandSafetyExtensionRegistry


# The native resolver bounds each request to 4096 items and 64 scenarios.
# Split fixture requests below those limits before asking the resident.
_MAX_ITEMS_PER_REQUEST: Final = 2048

_MAX_SCENARIOS_PER_REQUEST: Final = 64

_OPT_BOOL: Final = (bool, type(None))


@dataclass(frozen=True, slots=True)
class ControlItem:
    """One resolution: the identities to resolve and, optionally, one to test for activity."""

    extension_ids: tuple[str, ...] = ()
    permission_ids: tuple[str, ...] = ()
    active_extension_id: str | None = None


@dataclass(frozen=True, slots=True)
class ControlScenario:
    """Items resolved against one set of layers on one surface."""

    layers: tuple[ExtensionControlLayer, ...]
    items: tuple[ControlItem, ...]
    surface: ControlSurface = ControlSurface.COMMAND_EVALUATION
    authority_failure: ResolverFailureCode | None = None


@dataclass(frozen=True, slots=True)
class ControlAnswer:
    """The effective state of one item."""

    blocked: bool
    reason_codes: tuple[str, ...]
    failures: tuple[ControlResolverFailure, ...]
    explicitly_enabled_permission_ids: tuple[str, ...]
    active: bool | None


@dataclass(frozen=True, slots=True)
class ScenarioAnswer:
    """A scenario's lockdown state and the answer to each of its items, in order."""

    global_lockdown: bool
    items: tuple[ControlAnswer, ...]


_ITEM_FIELDS: Final = {
    "blocked": bool,
    "factor_reason_codes": list,
    "failures": list,
    "explicitly_enabled_permission_ids": list,
    "active": _OPT_BOOL,
}


def _answer(value: object, item: ControlItem) -> ControlAnswer:
    fields = _shape(value, _ITEM_FIELDS)
    # The answer carries an activity verdict exactly when the item asked for one.
    if (fields["active"] is None) != (item.active_extension_id is None):
        raise _invalid()
    return ControlAnswer(
        fields["blocked"],
        _strings(fields["factor_reason_codes"]),
        _failures(fields["failures"]),
        _strings(fields["explicitly_enabled_permission_ids"]),
        fields["active"],
    )


def _scenario_answers(value: object, asked: Sequence[Sequence[ControlItem]]) -> list[ScenarioAnswer]:
    if not isinstance(value, list) or len(value) != len(asked):
        raise _invalid()
    scenarios: list[ScenarioAnswer] = []
    for raw, items in zip(value, asked, strict=True):
        fields = _shape(raw, {"global_lockdown": bool, "results": list})
        results = fields["results"]
        if len(results) != len(items):
            raise _invalid()
        scenarios.append(
            ScenarioAnswer(
                fields["global_lockdown"],
                tuple(_answer(result, item) for result, item in zip(results, items, strict=True)),
            )
        )
    return scenarios


def _item_wire(item: ControlItem) -> dict[str, object]:
    return {
        "extension_ids": list(item.extension_ids),
        "permission_ids": list(item.permission_ids),
        "active_extension_id": item.active_extension_id,
    }


@dataclass(frozen=True, slots=True)
class _Piece:
    """A scenario, or a run of its items when it is larger than one request."""

    index: int
    wire: dict[str, object]
    items: tuple[ControlItem, ...]
    size: int


def _pieces(scenarios: Sequence[ControlScenario]) -> Iterator[_Piece]:
    for index, scenario in enumerate(scenarios):
        layers = [_layer_wire(layer) for layer in islice(scenario.layers, MAX_CONTROL_LAYERS + 1)]
        base: dict[str, object] = {
            "layers": layers,
            "surface": scenario.surface.value,
            "authority_failure": None if scenario.authority_failure is None else scenario.authority_failure.value,
        }
        for start in range(0, max(len(scenario.items), 1), _MAX_ITEMS_PER_REQUEST):
            items = scenario.items[start : start + _MAX_ITEMS_PER_REQUEST]
            wire = {**base, "items": [_item_wire(item) for item in items]}
            yield _Piece(index, wire, items, _wire_bytes(wire))


def _batches(pieces: Iterable[_Piece], registry_bytes: int) -> Iterator[list[_Piece]]:
    """Group pieces into requests that stay inside every resident bound.

    Each request carries the registry, so a piece that cannot fit beside it has
    no request to travel in and the whole question is refused.
    """

    batch: list[_Piece] = []
    batch_items = 0
    batch_bytes = registry_bytes
    for piece in pieces:
        if registry_bytes + piece.size > _MAX_BATCH_BYTES:
            raise _too_large()
        if batch and (
            len(batch) >= _MAX_SCENARIOS_PER_REQUEST
            or batch_items + len(piece.items) > _MAX_ITEMS_PER_REQUEST
            or batch_bytes + piece.size > _MAX_BATCH_BYTES
        ):
            yield batch
            batch, batch_items, batch_bytes = [], 0, registry_bytes
        batch.append(piece)
        batch_items += len(piece.items)
        batch_bytes += piece.size
    if batch:
        yield batch


def resolve_scenarios(
    registry: CommandSafetyExtensionRegistry,
    scenarios: Sequence[ControlScenario],
    *,
    guard_home: Path | None = None,
    trust_classes: bool = False,
) -> tuple[ScenarioAnswer, ...]:
    """Resolve every scenario's items against ``registry``, one answer per scenario in order.

    ``trust_classes`` sends each extension's curated trust class; it is needed
    only by items that ask whether an extension is active.
    """

    if not scenarios:
        return ()
    registry_wire = _registry_wire(registry, trust_classes=trust_classes)
    # Size every piece before the first ask, so a question that cannot be
    # carried is refused without a partial round of requests.
    batches = list(_batches(list(_pieces(scenarios)), _wire_bytes(registry_wire)))
    items: list[list[ControlAnswer]] = [[] for _ in scenarios]
    lockdowns: list[bool | None] = [None] * len(scenarios)
    for batch in batches:
        query: dict[str, object] = {
            "kind": "resolve",
            "registry": registry_wire,
            "scenarios": [piece.wire for piece in batch],
        }
        asked = [piece.items for piece in batch]
        answered: list[ScenarioAnswer] = _ask(
            query,
            guard_home,
            {"scenarios": list},
            lambda payload, asked=asked: _scenario_answers(payload["scenarios"], asked),
        )
        for piece, answer in zip(batch, answered, strict=True):
            # Every piece of one scenario resolves the same layers.
            if lockdowns[piece.index] not in (None, answer.global_lockdown):
                raise _invalid()
            lockdowns[piece.index] = answer.global_lockdown
            items[piece.index].extend(answer.items)
    return tuple(
        ScenarioAnswer(bool(lockdown), tuple(answers)) for lockdown, answers in zip(lockdowns, items, strict=True)
    )
