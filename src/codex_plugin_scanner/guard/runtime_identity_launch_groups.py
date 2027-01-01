"""Validate the finite native launch projection before mapping local server labels."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from .runtime_identity_assessment import RuntimeIdentityError

_MAX_LAUNCHES = 2048
_MAX_OBSERVATIONS = 128
_ROLES = frozenset({"launch", "interpreter"})
_LOOKUPS = frozenset({"search_path", "configured_path"})


@dataclass(frozen=True)
class LaunchProjection:
    count: int
    groups: tuple[tuple[tuple[int, str], ...], ...]
    unresolved: tuple[tuple[int, str], ...]
    truncated_only: tuple[int, ...]


def _invalid() -> RuntimeIdentityError:
    return RuntimeIdentityError("runtime_identity_probe_failed")


def _ordinal(value: object, count: int) -> int:
    if type(value) is not int or not 0 <= value < count:
        raise _invalid()
    return value


def _indexed_rows(value: object, count: int, kinds: frozenset[str]) -> tuple[tuple[int, str], ...]:
    if not isinstance(value, list) or len(value) > count:
        raise _invalid()
    rows: list[tuple[int, str]] = []
    for row in value:
        if not isinstance(row, list) or len(row) != 2 or not isinstance(row[1], str) or row[1] not in kinds:
            raise _invalid()
        index = _ordinal(row[0], count)
        if rows and rows[-1][0] >= index:
            raise _invalid()
        rows.append((index, row[1]))
    return tuple(rows)


def _absolute_path(value: object) -> str:
    if not isinstance(value, str) or not value or "\0" in value or not Path(value).is_absolute():
        raise _invalid()
    return value


def _requested_path(value: object) -> str:
    if not isinstance(value, str) or not value or "\0" in value:
        raise _invalid()
    path = Path(value)
    if path.is_absolute():
        return value
    # The existing Windows explicit-launch resolver can emit the drive-relative
    # spelling after joining it to an absolute launch directory. This is a
    # diagnostic location label, not an absolute path for reopening a file.
    drive = path.drive
    if (
        len(drive) == 2
        and drive[0] in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        and drive[1] == ":"
        and not path.root
        and len(path.parts) > 1
    ):
        return value
    raise _invalid()


def _bound_observation_paths(observations: list[object], locations: list[object]) -> list[str]:
    if len(observations) != len(locations) or len(observations) > _MAX_OBSERVATIONS:
        raise _invalid()
    paths: list[str] = []
    for observation, location in zip(observations, locations, strict=True):
        if not isinstance(observation, dict) or not isinstance(location, dict):
            raise _invalid()
        if (
            not {"requested_path", "location_id", "artifact_id", "state", "resolved_path", "reason"}
            <= observation.keys()
        ):
            raise _invalid()
        if not {"location_id", "artifact_id", "state"} <= location.keys():
            raise _invalid()
        path = _requested_path(observation["requested_path"])
        try:
            encoded = path.encode("utf-8")
        except UnicodeEncodeError as error:
            raise _invalid() from error
        location_id = "path:" + hashlib.sha256(b"guard.runtime-probe-location.v1\0" + encoded).hexdigest()
        if observation["location_id"] != location_id or location["location_id"] != location_id:
            raise _invalid()
        state = observation["state"]
        artifact = observation["artifact_id"]
        if (
            not isinstance(state, str)
            or state not in {"present", "missing", "unknown"}
            or location["state"] != state
            or location["artifact_id"] != artifact
            or (state == "present" and (not isinstance(artifact, str) or not artifact))
            or (state != "present" and artifact is not None)
        ):
            raise _invalid()
        resolved = observation["resolved_path"]
        if resolved is not None or state == "present":
            _absolute_path(resolved)
        paths.append(path)
    if paths != sorted(set(paths)):
        raise _invalid()
    return paths


def parse_launch_projection(
    value: object, observations: list[object], locations: list[object], truncated: bool
) -> LaunchProjection:
    if not isinstance(value, dict) or set(value) != {"count", "groups", "unresolved", "truncated_only"}:
        raise _invalid()
    count = value["count"]
    groups = value["groups"]
    skipped = value["truncated_only"]
    if (
        type(count) is not int
        or not 0 < count <= _MAX_LAUNCHES
        or not isinstance(groups, list)
        or len(groups) != len(observations)
        or len(groups) > _MAX_OBSERVATIONS
        or not isinstance(skipped, list)
        or len(skipped) > count
        or (skipped and not truncated)
    ):
        raise _invalid()
    _bound_observation_paths(observations, locations)
    parsed_groups = tuple(_indexed_rows(group, count, _ROLES) for group in groups)
    roles: dict[int, set[str]] = {}
    for group in parsed_groups:
        if not group:
            raise _invalid()
        for index, role in group:
            seen = roles.setdefault(index, set())
            if role in seen:
                raise _invalid()
            seen.add(role)
    if not truncated and any("launch" not in seen for seen in roles.values()):
        raise _invalid()
    unresolved = _indexed_rows(value["unresolved"], count, _LOOKUPS)
    truncated_only = tuple(_ordinal(index, count) for index in skipped)
    if list(truncated_only) != sorted(set(truncated_only)):
        raise _invalid()
    resolved_ids = set(roles)
    unresolved_ids = {index for index, _ in unresolved}
    skipped_ids = set(truncated_only)
    if (
        resolved_ids & unresolved_ids
        or resolved_ids & skipped_ids
        or unresolved_ids & skipped_ids
        or resolved_ids | unresolved_ids | skipped_ids != set(range(count))
    ):
        raise _invalid()
    return LaunchProjection(count, parsed_groups, unresolved, truncated_only)
