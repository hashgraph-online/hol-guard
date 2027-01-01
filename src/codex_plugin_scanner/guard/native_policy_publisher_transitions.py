"""Read native publisher dispatch tables and project optional fields before publication."""

from __future__ import annotations

import contextlib
import json
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast

from .mdm import runtime_request
from .mdm.runtime_request import runtime_answer
from .native_hook_availability import offline_availability
from .native_policy_snapshot_codec import _canonical_json_bytes_v3, _digest_v3, bounded_text
from .native_policy_snapshot_constants import NativePolicySnapshotError

OBSERVATIONS = offline_availability()["hook_observations"]
_SCHEMA = "guard-policy-publisher-transitions.v1"
# The complete v1 program is invariant across installations. Reject even a
# well-shaped reply that changes a single transition before sharing it.
_PROGRAM_DIGEST = "bd604bbfbd2bc8f8660c0eaef4e921d5e9b91e241b770c02ad2d3bad22ee85d9"
# One status check and one command, each a new process. A busy Windows machine
# needs about a second for either, and a publisher without this plan never
# publishes, so the wait has room for both. A caller's own deadline still wins.
_LOAD_TIMEOUT_SECONDS = 5.0
_Table = Mapping[tuple[bool, ...], str]


@dataclass(frozen=True, slots=True)
class PublisherTransitions:
    wake: _Table
    tick: _Table
    registration: _Table
    cache: _Table
    monitor: _Table


_loaded: PublisherTransitions | None = None


def project_optional_fields(
    binding: Mapping[str, object], *, deadline: float | None = None
) -> dict[str, object] | None:
    """Ask Rust which optional fields an earlier publisher can carry before its first push."""
    plan = OBSERVATIONS["legacy"]
    limit = time.monotonic() + 2.0
    facts = {k: binding[k] for k in OBSERVATIONS["fields"] if k in binding}
    secret, identifier = OBSERVATIONS["key_pair"]
    # Only the alphabet membership and length may leave this process for projection.
    if secret in facts:
        encoded = bounded_text(facts[secret], OBSERVATIONS["limits"]["encoded_key_bytes"])
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        facts[secret] = "".join("A" if ch in alphabet else "!" for ch in encoded)
    answer = runtime_request.runtime_answer(
        plan["feature"],
        plan["command"],
        {
            "schema": plan["schema"],
            "observations": facts,
            "single_root_absolute": os.name == "nt" and os.path.isabs("\\"),
        },
        deadline=min(limit, deadline) if deadline is not None else limit,
        output_limit=1024,
        bounded_input=True,
        allow_bundled_helper=True,
    )
    fields = answer.get("fields") if answer and answer.get("schema") == plan["schema"] else None
    if not isinstance(fields, list) or any(not isinstance(k, str) or k not in facts for k in fields):
        return None
    if len(set(fields)) != len(fields) or (secret in fields) != (identifier in fields):
        return None
    result = {k: v for k, v in binding.items() if k not in facts or k in fields}
    for key in OBSERVATIONS["sorted_maps"]:
        value = result.get(key)
        if isinstance(value, dict):
            result[key] = dict(sorted(value.items()))
    return result


def _table(rows: object) -> _Table:
    if not isinstance(rows, list):
        raise ValueError("invalid publisher transitions")
    return MappingProxyType({tuple(facts): action for facts, action in rows})


def _verified_program(filename: str, digest: str) -> dict[str, Any]:
    # Load before taking any publisher lock, including for earlier peers
    # that cannot compile this program. Only immutable instructions persist.
    path = Path(__file__).with_name("contracts") / filename
    program = json.loads(path.read_bytes())
    if _digest_v3(program) != digest:
        raise ValueError("invalid publisher transitions")
    return cast("dict[str, Any]", program)


def _program(filename: str, digest: str, *keys: str) -> tuple[_Table, ...]:
    program = _verified_program(filename, digest)
    return tuple(_table(program[key]) for key in keys)


_BINDING = _verified_program(
    "workspace-binding.v1.json", "2c761e7608cc8f043328c43a0639c6b94245e31ae5c724d04f0625c1d07adbe7"
)
BINDING_INITIAL = _table(_BINDING["initial"])
BINDING_OBSERVATION = _table(_BINDING["observation"])
BINDING_PREPARATION = MappingProxyType(
    {tuple(bits): MappingProxyType(fields) for bits, fields in _BINDING["preparation"]}
)
BINDING_READERS = MappingProxyType({key: tuple(names) for key, names in _BINDING["readers"].items()})
BINDING_OPTIONS = MappingProxyType({key: MappingProxyType(fields) for key, fields in _BINDING["workspace"].items()})
BINDING_COVERED_ONLY = frozenset(_BINDING["covered_only"])
BINDING_PENDING = frozenset(_BINDING["pending"])
del _BINDING


(
    WORKSPACE_PROBE,
    WORKSPACE_REGISTER,
    WORKSPACE_PROMOTE,
    WORKSPACE_READ,
    WORKSPACE_COVERAGE,
    WORKSPACE_FINISH,
) = _program(
    "workspace-publication.v1.json",
    "93e034127153f8e18bd2e59116dfeb62d0bba0dd96d3dfbf412a84f0c529fe3b",
    "probe",
    "register",
    "promote",
    "read",
    "coverage",
    "finish",
)

LANE_REVISION, LANE_REVIEW, LANE_REFRESH, _LANE_VIEW = _program(
    "direct-lane-reconcile.v1.json",
    "3093786080f1b0ec1ed840eee8225179b54e8f62c9be4c08bf33b33ebb4b00d7",
    "revision",
    "review",
    "refresh",
    "view",
)


def view_transition(bound: object, target: object, current: object) -> str:
    # Compare wire types, including booleans versus integers.
    identical = False
    if bound is not None and target is not None:
        with contextlib.suppress(NativePolicySnapshotError):
            identical = _canonical_json_bytes_v3(current) == _canonical_json_bytes_v3(bound)
    return _LANE_VIEW[bound is not None, target is not None, identical]


def loaded_transitions() -> PublisherTransitions | None:
    """Nonblocking lookup for threads that already hold the publisher barrier."""
    return _loaded


def publisher_transitions(*, deadline: float | None = None) -> PublisherTransitions | None:
    """Load outside the barrier. Never cache failures, a runtime path or publisher state."""
    global _loaded
    if _loaded is not None:
        return _loaded
    now = time.monotonic()
    if deadline is not None and deadline <= now:
        return None
    limit = now + _LOAD_TIMEOUT_SECONDS
    try:
        answer = runtime_answer(
            "native-policy-publisher-transitions-v1",
            "policy-publisher-transitions",
            {"schema": _SCHEMA},
            output_limit=8192,
            deadline=limit if deadline is None else min(limit, deadline),
            allow_bundled_helper=True,
        )
        if answer is None or _digest_v3(answer) != _PROGRAM_DIGEST:
            return None
        plan = PublisherTransitions(
            wake=_table(answer["wake"]),
            tick=_table(answer["tick"]),
            registration=_table(answer["registration"]),
            cache=_table(answer["cache"]),
            monitor=_table(answer["monitor"]),
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    _loaded = plan
    return plan
