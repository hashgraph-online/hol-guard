"""Bridge to the native ``runtime-identity-probe`` command.

The native command inspects each candidate executable without starting it:
it resolves symlinks, hashes the file and infers family and version from the
install layout. It also resolves configured MCP server launches (search path
lookup, relative anchoring and a script's ``#!`` interpreter) to the files to
describe. Asked for instances, it also lists the processes running from those
files, each bound to the build it started from, and keeps the running ones in
the Guard home for the next probe. This module only sends paths
or launch specs and checks the shape of the reply. Its ``artifacts``,
``locations`` and ``instances`` are valid input for ``runtime-identity-assess``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .runtime_identity_assessment import RuntimeIdentityError, run_native_identity_command
from .runtime_identity_launch_groups import LaunchProjection, parse_launch_projection

# Launch resolution and instances are additive capabilities of the same command.
RUNTIME_PROBE_LAUNCH_FEATURE = "runtime-identity-launch-v1"
RUNTIME_PROBE_INSTANCE_STORE_FEATURE = "runtime-identity-instance-store-v1"
RUNTIME_PROBE_COMMAND = "runtime-identity-probe"
RUNTIME_PROBE_SCHEMA = "guard.runtime-identity-probe.v1"
# The probe hashes whole files, so it gets more time than a plain assessment.
_PROBE_TIMEOUT_SECONDS = 60.0

_LOCATION_STATES = frozenset({"present", "missing", "unknown"})
_LAUNCH_STATES = frozenset({"resolved", "unresolved"})
_INSTANCE_STATES = frozenset({"running", "exited", "unknown"})
_INSTANCE_TEXT_KEYS = ("instance_id", "boot_identity", "start_identity", "artifact_id")
_ARTIFACT_TEXT_KEYS = ("artifact_id", "family", "os", "arch", "identity_assurance")


@dataclass(frozen=True)
class RuntimeInstanceCounts:
    running: int
    exited: int
    unidentified: int


@dataclass(frozen=True)
class RuntimeProbe:
    artifacts: tuple[dict[str, object], ...]
    locations: tuple[dict[str, object], ...]
    observations: tuple[dict[str, object], ...]
    # One row per launch spec sent, in order; empty for a path-only probe.
    launches: tuple[dict[str, object], ...] = ()
    candidate_limit_reached: bool = False
    # ``None`` when instances were not asked for.
    instances: tuple[dict[str, object], ...] | None = None
    unbound_processes: int = 0
    instance_limit_reached: bool = False
    instance_counts: RuntimeInstanceCounts | None = None
    launch_projection: LaunchProjection | None = None


def probe_runtime_launches(
    launches: Sequence[Mapping[str, object]],
    *,
    environment: Mapping[str, str],
    candidate_limit: int,
    instance_home: Path | None = None,
    compact_launches: bool = False,
) -> RuntimeProbe:
    """Resolve configured launches and describe their executables natively, never running them.

    Each launch carries ``command``, ``launch_dir`` and optionally the server's
    own ``configured_path``. ``environment`` holds only the process values a
    search path may reference; the native command never echoes them.

    ``instance_home`` asks for running instances too. The native probe reads
    what an earlier probe stored there, so a file replaced since keeps its old
    build, and stores the instances it saw running.
    """

    if not launches:
        return RuntimeProbe(artifacts=(), locations=(), observations=())
    request: dict[str, object] = {
        "launches": [dict(launch) for launch in launches],
        "environment": dict(environment),
        "candidate_limit": candidate_limit,
    }
    if instance_home is None:
        return _probe(RUNTIME_PROBE_LAUNCH_FEATURE, request, compact_launches=compact_launches)
    home = str(instance_home.absolute())
    return _probe(
        RUNTIME_PROBE_INSTANCE_STORE_FEATURE,
        {**request, "instances": True, "instance_home": home},
        compact_launches=compact_launches,
    )


def _probe(feature: str, request: dict[str, object], *, compact_launches: bool) -> RuntimeProbe:
    reply = run_native_identity_command(
        feature,
        RUNTIME_PROBE_COMMAND,
        request,
        timeout_seconds=_PROBE_TIMEOUT_SECONDS,
        compact_launches=compact_launches,
    )
    if reply.get("ok") is not True:
        error = reply.get("error")
        raise RuntimeIdentityError(error if isinstance(error, str) and error else "runtime_identity_probe_failed")
    return _parse_result(reply.get("result"))


def _parse_result(result: object) -> RuntimeProbe:
    if not isinstance(result, dict) or result.get("schema") != RUNTIME_PROBE_SCHEMA:
        raise RuntimeIdentityError("runtime_identity_probe_failed")
    artifacts = result.get("artifacts")
    locations = result.get("locations")
    observations = result.get("observations")
    launches = result.get("launches", [])
    limit_reached = result.get("candidate_limit_reached", False)
    instances = result.get("instances")
    unbound = result.get("unbound_processes", 0)
    instance_limit_reached = result.get("instance_limit_reached", False)
    if not (
        isinstance(artifacts, list)
        and isinstance(locations, list)
        and isinstance(observations, list)
        and isinstance(launches, list)
        and isinstance(limit_reached, bool)
        and (instances is None or isinstance(instances, list))
        and isinstance(unbound, int)
        and not isinstance(unbound, bool)
        and unbound >= 0
        and isinstance(instance_limit_reached, bool)
    ):
        raise RuntimeIdentityError("runtime_identity_probe_failed")
    projection = None
    if "launch_projection" in result:
        if "launches" in result or "candidate_limit_reached" not in result:
            raise RuntimeIdentityError("runtime_identity_probe_failed")
        projection = parse_launch_projection(result["launch_projection"], observations, locations, limit_reached)
        # The ordinal table is bound to a single artifact per ID. Check the
        # type before the legacy parser builds its set of artifact IDs.
        if any(
            not isinstance(row, dict) or not isinstance(row.get("artifact_id"), str) or not row["artifact_id"]
            for row in artifacts
        ) or len({row["artifact_id"] for row in artifacts}) != len(artifacts):
            raise RuntimeIdentityError("runtime_identity_probe_failed")
    artifact_ids: set[object] = {row.get("artifact_id") for row in artifacts if isinstance(row, dict)}
    location_ids: set[object] = {row.get("location_id") for row in locations if isinstance(row, dict)}
    if not (
        all(_artifact_ok(row) for row in artifacts)
        and all(_location_ok(row, artifact_ids) for row in locations)
        and all(_observation_ok(row) for row in observations)
        and all(_launch_ok(row, index) for index, row in enumerate(launches))
        and all(_instance_ok(row, artifact_ids, location_ids) for row in instances or ())
    ):
        raise RuntimeIdentityError("runtime_identity_probe_failed")
    return RuntimeProbe(
        artifacts=tuple(artifacts),
        locations=tuple(locations),
        observations=tuple(observations),
        launches=tuple(launches),
        candidate_limit_reached=limit_reached,
        instances=None if instances is None else tuple(instances),
        unbound_processes=unbound,
        instance_limit_reached=instance_limit_reached,
        launch_projection=projection,
        instance_counts=(
            _parse_instance_counts(result["instance_counts"], instances) if "instance_counts" in result else None
        ),
    )


def _parse_instance_counts(value: object, instances: list[object] | None) -> RuntimeInstanceCounts:
    if not isinstance(value, dict) or set(value) != {"running", "exited", "unidentified"} or instances is None:
        raise RuntimeIdentityError("runtime_identity_probe_failed")
    counts = tuple(value[key] for key in ("running", "exited", "unidentified"))
    if not all(type(count) is int and count >= 0 for count in counts):
        raise RuntimeIdentityError("runtime_identity_probe_failed")
    running, exited, unidentified = counts
    if running + exited > len(instances) or unidentified > running:
        raise RuntimeIdentityError("runtime_identity_probe_failed")
    return RuntimeInstanceCounts(running, exited, unidentified)


def _artifact_ok(row: object) -> bool:
    if not isinstance(row, dict):
        return False
    assurance = row.get("identity_assurance")
    # The probe infers from paths, so it can never report a trusted identity.
    return (
        all(isinstance(row.get(key), str) for key in _ARTIFACT_TEXT_KEYS)
        and assurance in {"unknown", "self_reported"}
        and (row.get("version") is None or isinstance(row.get("version"), str))
        # Only a process whose file was replaced runs bytes nobody hashed.
        and (isinstance(row.get("executable_sha256"), str) or assurance == "unknown")
    )


def _location_ok(row: object, artifact_ids: set[object]) -> bool:
    if not isinstance(row, dict) or not isinstance(row.get("location_id"), str):
        return False
    artifact_id = row.get("artifact_id")
    return row.get("state") in _LOCATION_STATES and (artifact_id is None or artifact_id in artifact_ids)


def _observation_ok(row: object) -> bool:
    return (
        isinstance(row, dict)
        and isinstance(row.get("location_id"), str)
        and isinstance(row.get("requested_path"), str)
        and row.get("state") in _LOCATION_STATES
        and (row.get("resolved_path") is None or isinstance(row.get("resolved_path"), str))
        and (row.get("reason") is None or isinstance(row.get("reason"), str))
    )


def _launch_ok(row: object, index: int) -> bool:
    return (
        isinstance(row, dict)
        and row.get("index") == index
        and row.get("state") in _LAUNCH_STATES
        and (row.get("lookup") is None or isinstance(row.get("lookup"), str))
        and isinstance(row.get("targets"), list)
    )


def _instance_ok(row: object, artifact_ids: set[object], location_ids: set[object]) -> bool:
    if not isinstance(row, dict):
        return False
    pid = row.get("pid")
    location_id = row.get("location_id")
    return (
        all(isinstance(row.get(key), str) and row.get(key) for key in _INSTANCE_TEXT_KEYS)
        and isinstance(pid, int)
        and not isinstance(pid, bool)
        and pid > 0
        and row.get("artifact_id") in artifact_ids
        and (location_id is None or location_id in location_ids)
        and row.get("state") in _INSTANCE_STATES
        and row.get("coverage") == "observed_only"
    )


__all__ = [
    "RUNTIME_PROBE_INSTANCE_STORE_FEATURE",
    "RUNTIME_PROBE_LAUNCH_FEATURE",
    "RuntimeInstanceCounts",
    "RuntimeProbe",
    "probe_runtime_launches",
]
