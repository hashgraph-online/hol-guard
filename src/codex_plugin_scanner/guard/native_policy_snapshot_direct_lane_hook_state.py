"""Bound direct-hook host observations for the native publisher.

Current helpers normalize optional hook facts; the legacy projection is used
only for an older selected helper or a header that cannot carry observations.
"""

from __future__ import annotations

import base64
import os
from collections.abc import Mapping, Sequence

DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE = "native-policy-snapshot-direct-lane-hook-observations-v1"

# Framing limits shared with the prior publisher and native direct-lane DTO.
_MAX_PATH_BYTES = 4096
_MAX_HARNESS_POSTURES = 32
_MAX_HARNESS_KEY_BYTES = 64
_HARNESS_POSTURES = frozenset({"protected", "extra_careful", "watch"})
_MAX_SINK_ARGS = 8
_MAX_SINK_ARG_BYTES = 16_384
_MAX_INTEGRITY_KEY_B64_BYTES = 2048
_MAX_INTEGRITY_KEY_ID_BYTES = 256


def _path_valid(value: str) -> bool:
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return 0 < len(encoded) <= _MAX_PATH_BYTES and "\0" not in value and os.path.isabs(value)


def _integrity_key_fields(integrity_key: tuple[bytes, str]) -> dict[str, str] | None:
    key, key_id = integrity_key
    if not isinstance(key, bytes) or not key or not isinstance(key_id, str):
        return None
    encoded = base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii")
    return _encoded_integrity_key_fields(encoded, key_id)


def _encoded_integrity_key_fields(encoded: object, key_id: object) -> dict[str, str] | None:
    # Compatibility projection of the existing encoded key; never decode a
    # second copy of master material just to select an older wire shape.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    if (
        not isinstance(encoded, str)
        or not isinstance(key_id, str)
        or not 0 < len(encoded) <= _MAX_INTEGRITY_KEY_B64_BYTES
    ):
        return None
    if any(char not in alphabet for char in encoded) or len(encoded) % 4 == 1:
        return None
    tail = len(encoded) % 4
    if (tail == 2 and alphabet.index(encoded[-1]) % 16) or (tail == 3 and alphabet.index(encoded[-1]) % 4):
        return None
    try:
        key_id_bytes = key_id.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if not 0 < len(key_id_bytes) <= _MAX_INTEGRITY_KEY_ID_BYTES or any(
        ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F for char in key_id
    ):
        return None
    return {"integrity_key_b64": encoded, "integrity_key_id": key_id}


def _sink_command_valid(command: Sequence[str]) -> bool:
    def arg_valid(value: str) -> bool:
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError:
            return False
        return 0 < len(encoded) <= _MAX_SINK_ARG_BYTES and "\0" not in value

    return (
        0 < len(command) <= _MAX_SINK_ARGS
        and _path_valid(command[0])
        and all(isinstance(value, str) and arg_valid(value) for value in command)
    )


def with_direct_hook_state(
    binding: Mapping[str, object] | None,
    *,
    home_dir: str,
    harness_postures: Mapping[str, str],
    local_cli_block_rules: bool,
    evidence_drain: bool,
    contained_sink_command: Sequence[str] | None = None,
    integrity_key: tuple[bytes, str] | None = None,
    connector_setup_notice: bool = False,
    resident_activity: bool = False,
) -> dict[str, object] | None:
    """Add the daemon state a direct hook needs beyond the snapshot.

    A field the resident cannot accept is left out, so the lane still proves
    freshness and direct hooks defer as incomplete. ``evidence_drain`` is
    true only while this daemon drains the evidence of direct answers.
    Without ``contained_sink_command`` a Claude Code sandbox requirement
    defers to this daemon, which routes it. Without ``integrity_key`` a
    Claude PermissionRequest with a pending notice defers to this daemon.
    ``connector_setup_notice`` is true only while the evidence drain raises
    the setup notice of a connector review the resident queued; without it
    such a review defers to this daemon. ``resident_activity`` is true only
    while the evidence drain skips the command activity the resident queued
    for a direct answer; without it the drain records every activity.
    """

    if binding is None:
        return None
    bound: dict[str, object] = {
        **binding,
        "local_cli_block_rules": local_cli_block_rules,
        "evidence_drain": evidence_drain,
    }
    if _path_valid(home_dir):
        bound["home_dir"] = home_dir
    if len(harness_postures) <= _MAX_HARNESS_POSTURES and all(
        0 < len(harness.encode("utf-8", "surrogatepass")) <= _MAX_HARNESS_KEY_BYTES and posture in _HARNESS_POSTURES
        for harness, posture in harness_postures.items()
    ):
        bound["harness_postures"] = dict(sorted(harness_postures.items()))
    if contained_sink_command is not None and _sink_command_valid(contained_sink_command):
        bound["contained_sink_command"] = list(contained_sink_command)
    if integrity_key is not None and (fields := _integrity_key_fields(integrity_key)) is not None:
        bound.update(fields)
    if connector_setup_notice:
        bound["connector_setup_notice"] = True
    if resident_activity:
        bound["resident_activity"] = True
    return bound


def _bounded_text_observation(value: object, limit: int) -> str:
    """An unencodable/oversized field is represented by an invalid empty fact."""

    if not isinstance(value, str):
        return ""
    try:
        return value if len(value.encode("utf-8")) <= limit else ""
    except UnicodeEncodeError:
        return ""


def with_direct_hook_observations(
    binding: Mapping[str, object] | None,
    *,
    home_dir: str,
    harness_postures: Mapping[str, str],
    local_cli_block_rules: bool,
    evidence_drain: bool,
    contained_sink_command: Sequence[str] | None = None,
    integrity_key: tuple[bytes, str] | None = None,
    connector_setup_notice: bool = False,
    resident_activity: bool = False,
) -> dict[str, object] | None:
    """Carry bounded observations; Rust selects the usable optional fields."""

    if binding is None:
        return None
    # The old canonical codec fails on a lone surrogate in a posture name
    # that otherwise passed the old predicate. Preserve that exact pre-wire
    # behavior, and the legacy overlay contract if a caller already bound a
    # hook field. Ordinary publication starts with paths/inputs only.
    if {
        "home_dir",
        "harness_postures",
        "contained_sink_command",
        "integrity_key_b64",
        "integrity_key_id",
    } & binding.keys() or any(
        isinstance(name, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in name) for name in harness_postures
    ):
        return with_direct_hook_state(
            binding,
            home_dir=home_dir,
            harness_postures=harness_postures,
            local_cli_block_rules=local_cli_block_rules,
            evidence_drain=evidence_drain,
            contained_sink_command=contained_sink_command,
            integrity_key=integrity_key,
            connector_setup_notice=connector_setup_notice,
            resident_activity=resident_activity,
        )
    bound: dict[str, object] = {
        **binding,
        "home_dir": _bounded_text_observation(home_dir, _MAX_PATH_BYTES),
        "harness_postures": (
            {
                _bounded_text_observation(name, _MAX_HARNESS_KEY_BYTES): _bounded_text_observation(
                    posture, _MAX_HARNESS_KEY_BYTES
                )
                for name, posture in harness_postures.items()
            }
            if len(harness_postures) <= _MAX_HARNESS_POSTURES
            else {"": ""}
        ),
        "local_cli_block_rules": local_cli_block_rules,
        "evidence_drain": evidence_drain,
    }
    if contained_sink_command is not None:
        bound["contained_sink_command"] = (
            [_bounded_text_observation(arg, _MAX_SINK_ARG_BYTES) for arg in contained_sink_command]
            if len(contained_sink_command) <= _MAX_SINK_ARGS
            else []
        )
    if integrity_key is not None:
        key, key_id = integrity_key
        # Limit encoding work before sending a key observation. The current
        # publisher obtains this material from the same existing read-only
        # keyring getter; no key is ever created by this transport.
        bound["integrity_key_b64"] = (
            base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii")
            if isinstance(key, bytes) and len(key) <= _MAX_INTEGRITY_KEY_B64_BYTES * 3 // 4
            else ""
        )
        bound["integrity_key_id"] = _bounded_text_observation(key_id, _MAX_INTEGRITY_KEY_ID_BYTES)
    if connector_setup_notice:
        bound["connector_setup_notice"] = True
    if resident_activity:
        bound["resident_activity"] = True
    return bound


def legacy_hook_state_from_observations(binding: Mapping[str, object]) -> dict[str, object]:
    """Project bounded observations for an older helper or overlarge header.

    This selection happens before the native publisher receives its first
    input. It is never a retry after a push/ACK may have committed.
    """

    bound = dict(binding)
    home = bound.pop("home_dir", "")
    postures = bound.pop("harness_postures", None)
    command = bound.pop("contained_sink_command", None)
    key_b64 = bound.pop("integrity_key_b64", None)
    key_id = bound.pop("integrity_key_id", None)
    integrity_fields = _encoded_integrity_key_fields(key_b64, key_id)
    result = with_direct_hook_state(
        {},
        home_dir=home if isinstance(home, str) else "",
        harness_postures=postures if isinstance(postures, dict) else {"": ""},
        local_cli_block_rules=False,
        evidence_drain=False,
        contained_sink_command=command if isinstance(command, (list, tuple)) else None,
    )
    assert result is not None
    if integrity_fields is not None:
        result.update(integrity_fields)
    # Preserve the exact existing required flags, even if a malformed caller
    # supplied them. The native admission check must remain the final arbiter.
    result.pop("local_cli_block_rules")
    result.pop("evidence_drain")
    return {**bound, **result}
