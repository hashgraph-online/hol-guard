"""The box self-check record a broker case requires before it trusts the broker's audit log."""

from __future__ import annotations

import json
from pathlib import Path

SELF_CHECK = "broker-self-check-passed"
SELF_CHECK_DIRECTORY = ("egress-broker", "self-check")
SELF_CHECK_SCHEMA = "guard-egress-self-check.v1"
MAX_SELF_CHECK_RECORDS = 64
MAX_SELF_CHECK_BYTES = 16 * 1024


def self_check_passed(guard_home: Path) -> bool:
    """Whether every box self-check Guard recorded passed, and there is at least one."""
    directory = guard_home.joinpath(*SELF_CHECK_DIRECTORY)
    try:
        paths = sorted(path for path in directory.iterdir() if path.suffix == ".json")
    except OSError:
        return False
    if not paths or len(paths) > MAX_SELF_CHECK_RECORDS:
        return False
    for path in paths:
        try:
            if path.is_symlink() or path.stat().st_size > MAX_SELF_CHECK_BYTES:
                return False
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if not isinstance(record, dict):
            return False
        probes = record.get("probes")
        if (
            record.get("schema") != SELF_CHECK_SCHEMA
            or record.get("passed") is not True
            or not isinstance(probes, list)
            or not probes
            or not all(isinstance(probe, dict) and probe.get("ok") is True for probe in probes)
        ):
            return False
    return True
