"""Bound direct-hook host observations for the native publisher.

Current helpers normalize optional hook facts; the legacy projection is used
only for an older selected helper or a header that cannot carry observations.
"""

from __future__ import annotations

import base64
import os
import time
from collections.abc import Mapping, Sequence

from .native_hook_availability import offline_availability

_TRANSPORT = offline_availability()["hook_observations"]
DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE: str = _TRANSPORT["feature"]
_OPTIONAL_FIELDS: frozenset[str] = frozenset(_TRANSPORT["fields"])
_LIMITS: dict[str, int] = _TRANSPORT["limits"]
_LEGACY: dict[str, str] = _TRANSPORT["legacy"]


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
        {k: v for k, v in binding.items() if k not in _OPTIONAL_FIELDS},
        home_dir=home_dir,
        harness_postures=harness_postures,
        local_cli_block_rules=local_cli_block_rules,
        evidence_drain=evidence_drain,
        contained_sink_command=contained_sink_command,
        integrity_key=integrity_key,
        connector_setup_notice=connector_setup_notice,
        resident_activity=resident_activity,
    )
    return legacy_hook_state_from_observations(raw)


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
    if _OPTIONAL_FIELDS & binding.keys():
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
        "home_dir": _bounded_text_observation(home_dir, _LIMITS["path_bytes"]),
        "harness_postures": (
            {
                _bounded_text_observation(name, _LIMITS["harness_bytes"]): _bounded_text_observation(
                    posture, _LIMITS["harness_bytes"]
                )
                for name, posture in harness_postures.items()
            }
            if len(harness_postures) <= _LIMITS["postures"]
            else {"": ""}
        ),
        "local_cli_block_rules": local_cli_block_rules,
        "evidence_drain": evidence_drain,
    }
    if contained_sink_command is not None:
        bound["contained_sink_command"] = (
            [_bounded_text_observation(arg, _LIMITS["argument_bytes"]) for arg in contained_sink_command]
            if len(contained_sink_command) <= _LIMITS["sink_args"]
            else []
        )
    if integrity_key is not None:
        key, key_id = integrity_key
        # Limit encoding work before sending a key observation. The current
        # publisher obtains this material from the same existing read-only
        # keyring getter; no key is ever created by this transport.
        bound["integrity_key_b64"] = (
            base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii")
            if isinstance(key, bytes) and len(key) <= _LIMITS["raw_key_bytes"]
            else ""
        )
        bound["integrity_key_id"] = _bounded_text_observation(key_id, _LIMITS["key_id_bytes"])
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
    facts = {k: binding[k] for k in _OPTIONAL_FIELDS if k in binding}
    # The normalizer needs only length and alphabet membership. Keep the
    # actual master material out of the helper request and response.
    if "integrity_key_b64" in facts:
        encoded = _bounded_text_observation(facts["integrity_key_b64"], _LIMITS["encoded_key_bytes"])
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        facts["integrity_key_b64"] = "".join("A" if ch in alphabet else "!" for ch in encoded)
    schema = _LEGACY["schema"]
    answer = runtime_answer(
        _LEGACY["feature"],
        _LEGACY["command"],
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
    result = {k: v for k, v in binding.items() if k not in _OPTIONAL_FIELDS or k in fields}
    postures = result.get("harness_postures")
    if isinstance(postures, dict):
        result["harness_postures"] = dict(sorted(postures.items()))
    return result
