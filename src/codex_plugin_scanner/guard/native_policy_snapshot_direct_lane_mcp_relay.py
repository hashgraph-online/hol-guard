"""The tool-call view the resident decides a relayed MCP tool call with.

The Python MCP proxy evaluates a ``tools/call`` under ``config_for_harness``
of the Guard config it loaded, binds the approval hash to that config's
tool-call fields plus its managed-policy and sandbox fields, and hands the
extension-control layers the store verified to the tool policy. A resident
that decides such a call for the native relay needs the same three inputs, as
the daemon had them when it published. A harness is bound only when the home
and every settled workspace agree on its view, and the layers only when the
publisher's command-control runtime holds readable ones; anything else is
left out and the relay's call defers. A bound harness also carries the
receipt redaction level a queued call's silent inbox row is written with,
when every config agrees on it; without it only such a call defers.

The native composer derives the harness views (``policy-effective`` op
``publish``); this module adds the extension layers and binds the view.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import TYPE_CHECKING, cast

from .native_policy_publisher_transitions import view_transition
from .native_policy_snapshot_codec import _validate_json_limits_v3
from .native_policy_snapshot_constants import NativePolicySnapshotError
from .runtime.extension_control_contract import ControlTargetKind, ExtensionControlLayer

if TYPE_CHECKING:
    from .native_policy_snapshot_publisher import NativePolicySnapshotPublisher

MCP_RELAY_BINDING_KEY = "mcp_relay"
MCP_RELAY_VIEW_SCHEMA = "guard-mcp-relay-view.v2"
_MAX_VIEW_BYTES = 262_144
_MAX_SAFE_INTEGER = 2**53 - 1


def _plain(value: object) -> bool:
    # Only values every encoder on the way reads identically: string keys,
    # no floats, safe integers.
    if value is None or isinstance(value, (bool, str)):
        return True
    if isinstance(value, int):
        return -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER
    if isinstance(value, list):
        return all(_plain(item) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and _plain(item) for key, item in value.items())
    return False


def _stable(value: object) -> object | None:
    """``value`` as the resident reads it, or ``None`` when it would differ."""

    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
        decoded = json.loads(encoded)
        _validate_json_limits_v3(decoded)
    except (NativePolicySnapshotError, RecursionError, TypeError, ValueError, UnicodeError):
        return None
    if len(encoded.encode("utf-8")) > _MAX_VIEW_BYTES or not _plain(decoded):
        return None
    return decoded


def _extension_layer_inputs(layers: tuple[ExtensionControlLayer, ...]) -> list[dict[str, object]]:
    """Project previously verified controls for the supported relay view schema."""
    return [
        {
            "kind": layer.kind.value,
            "global_lockdown": layer.global_lockdown,
            "controls": [
                {"target_id": control.target.target_id, "state": control.state.value}
                for control in layer.controls
                if control.target.kind is ControlTargetKind.EXTENSION
            ],
        }
        for layer in layers
    ]


def extension_layers(runtime: object) -> list[object] | None:
    """The extension-control layers the publisher last verified.

    They come from the command-control runtime the publisher compiled for the
    same binding, so the view never reads the store or its authority key.
    ``None`` when there is no runtime or its layers are unreadable.
    """

    from .runtime.extension_control_runtime import ExtensionControlRuntime

    if not isinstance(runtime, ExtensionControlRuntime):
        return None
    try:
        layers = _stable(_extension_layer_inputs(tuple(runtime.current().layers)))
    except Exception:
        return None
    return cast(list[object], layers) if isinstance(layers, list) else None


def mcp_relay_view(harnesses: Mapping[str, object] | None, layers: list[object] | None) -> dict[str, object] | None:
    """The binding's view, or ``None`` when no harness is bound."""

    if not harnesses:
        return None
    view: dict[str, object] = {"schema": MCP_RELAY_VIEW_SCHEMA, "harnesses": dict(harnesses)}
    if layers is not None:
        view["extension_layers"] = list(layers)
    stable = _stable(view)
    return cast(dict[str, object], stable) if isinstance(stable, dict) else None


class NativePolicySnapshotMcpRelayMixin:
    """Bind the MCP relay view into the direct lane and rebind once it moves."""

    # The view the open lane bound.
    _direct_lane_mcp_relay: dict[str, object] | None = None

    def _current_mcp_relay_view(self) -> dict[str, object] | None:
        publisher = cast("NativePolicySnapshotPublisher", self)
        runtime = getattr(publisher, "_command_control_runtime", None)
        return mcp_relay_view(publisher._compiled_mcp_relay_harnesses, extension_layers(runtime))

    def _with_mcp_relay_view(self, binding: dict[str, object] | None) -> dict[str, object] | None:
        """Add the view."""

        if binding is None:
            return binding
        view = self._current_mcp_relay_view()
        return binding if view is None else {**binding, MCP_RELAY_BINDING_KEY: view}

    def _bind_mcp_relay_view(self, binding: object) -> None:
        """Record the view an ACKed binding carries, for the reconcile recheck."""

        view = binding.get(MCP_RELAY_BINDING_KEY) if isinstance(binding, Mapping) else None
        self._direct_lane_mcp_relay = dict(cast(Mapping[str, object], view)) if isinstance(view, Mapping) else None

    def _recheck_direct_lane_mcp_relay(self) -> None:
        """Rebind the lane once the view it carries moves.

        Each reconcile compiles the configs and the command-control runtime
        again, so the view is compared here.
        """

        publisher = cast("NativePolicySnapshotPublisher", self)
        bound = self._direct_lane_mcp_relay
        if bound is None or publisher._direct_lane_ack_target is None:
            return
        if view_transition(bound, publisher._direct_lane_ack_target, self._current_mcp_relay_view()) == "rebind":
            publisher._rebind_direct_lane()
