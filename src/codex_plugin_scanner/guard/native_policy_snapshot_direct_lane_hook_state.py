"""Bound direct-hook host observations for the native publisher.

Current helpers normalize optional hook facts; the legacy projection is used
only for an older selected helper or a header that cannot carry observations.
"""

from __future__ import annotations

import base64
import os
import time
from collections.abc import Mapping, Sequence

DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE = "native-policy-snapshot-direct-lane-hook-observations-v1"

# Framing limits shared with the prior publisher and native direct-lane DTO.
_MAX_PATH_BYTES = 4096
_MAX_HARNESS_POSTURES = 32
_MAX_HARNESS_KEY_BYTES = 64
_MAX_SINK_ARGS = 8
_MAX_SINK_ARG_BYTES = 16_384
_MAX_INTEGRITY_KEY_B64_BYTES = 2048
_MAX_INTEGRITY_KEY_ID_BYTES = 256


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
    """Overlay native-selected facts on an earlier publisher's binding."""
    if binding is None:
        return None
    raw = _observations(
        {},
        home_dir=home_dir,
        harness_postures=harness_postures,
        local_cli_block_rules=local_cli_block_rules,
        evidence_drain=evidence_drain,
        contained_sink_command=contained_sink_command,
        integrity_key=integrity_key,
        connector_setup_notice=connector_setup_notice,
        resident_activity=resident_activity,
    )
    normalized = legacy_hook_state_from_observations(raw)
    return {**binding, **normalized} if normalized is not None else None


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
    # Reject unencodable posture names before publishing a partial map.
    if any(isinstance(name, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in name) for name in harness_postures):
        from .native_policy_snapshot_constants import NativePolicySnapshotError

        raise NativePolicySnapshotError("native_policy_snapshot_build_invalid")
    if {
        "home_dir",
        "harness_postures",
        "contained_sink_command",
        "integrity_key_b64",
        "integrity_key_id",
    } & binding.keys():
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
    return _observations(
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


def _observations(
    binding: Mapping[str, object],
    *,
    home_dir: str,
    harness_postures: Mapping[str, str],
    local_cli_block_rules: bool,
    evidence_drain: bool,
    contained_sink_command: Sequence[str] | None,
    integrity_key: tuple[bytes, str] | None,
    connector_setup_notice: bool,
    resident_activity: bool,
) -> dict[str, object]:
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


def legacy_hook_state_from_observations(
    binding: Mapping[str, object], *, deadline: float | None = None
) -> dict[str, object] | None:
    """Project bounded observations for an older helper or overlarge header.

    This selection happens before the native publisher receives its first
    input. It is never a retry after a push/ACK may have committed.
    """

    from .mdm.runtime_request import runtime_answer

    limit = time.monotonic() + 2.0
    optional = {"home_dir", "harness_postures", "contained_sink_command", "integrity_key_b64", "integrity_key_id"}
    facts = {k: binding[k] for k in optional if k in binding}
    # The normalizer needs only length and alphabet membership. Keep the
    # actual master material out of the helper request and response.
    if "integrity_key_b64" in facts:
        encoded = _bounded_text_observation(facts["integrity_key_b64"], _MAX_INTEGRITY_KEY_B64_BYTES)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        facts["integrity_key_b64"] = "".join("A" if ch in alphabet else "!" for ch in encoded)
    schema = "guard-policy-optional-facts.v1"
    answer = runtime_answer(
        "native-policy-optional-facts-v1",
        "policy-publisher-transitions",
        {"schema": schema, "observations": facts, "single_root_absolute": os.name == "nt" and os.path.isabs("\\")},
        deadline=min(limit, deadline) if deadline is not None else limit,
        output_limit=1024,
        bounded_input=True,
        allow_bundled_helper=True,
    )
    fields = answer.get("fields") if answer and answer.get("schema") == schema else None
    if not isinstance(fields, list) or any(not isinstance(k, str) or k not in facts for k in fields):
        return None
    if len(set(fields)) != len(fields) or ("integrity_key_b64" in fields) != ("integrity_key_id" in fields):
        return None
    result = {k: v for k, v in binding.items() if k not in optional or k in fields}
    postures = result.get("harness_postures")
    if isinstance(postures, dict):
        result["harness_postures"] = dict(sorted(postures.items()))
    return result
