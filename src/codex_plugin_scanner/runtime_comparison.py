"""Local transport for a trusted collector. Never import measurements from a report or receipt."""

from __future__ import annotations

import time
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal, cast

from .guard.mdm.runtime_request import runtime_answer
from .mcp_write_verification import WriteOutcome, verify_disposable_write
from .models import PackageSummary
from .release_measurement import PackageMeasurement as PackageMeasurement

if TYPE_CHECKING:
    from .mcp_write_verification import WriteSession

_SCHEMA = "guard.scanner-runtime-comparison.v1"
Category = Literal["calls", "egress", "files", "writes", "processes", "environment"]


@dataclass(frozen=True, slots=True, repr=False)
class ObservedEffects:
    """Positive measurements in scanner coordinates. No inferred effects from tool arguments."""

    tool_responses: tuple[str, ...] = ()
    connections: tuple[str, ...] = ()
    file_reads: tuple[str, ...] = ()
    file_writes: tuple[str, ...] = ()
    write_confirmed: bool = False
    child_programs: tuple[str, ...] = ()
    environment_reads: tuple[str, ...] = ()


def _checked_reply(answer: dict[str, object] | None, effects_seen: ObservedEffects) -> dict[str, object] | None:
    """Reject unexpected fields even on a local runtime response."""
    if not answer or answer.get("schema") != _SCHEMA:
        return None
    if answer.get("status") == "unavailable":
        if set(answer) == {"schema", "status", "reason"} and answer["reason"] in (
            "disabled",
            "missingIdentity",
            "differentRelease",
            "staleEvidence",
            "incompleteDeclarations",
        ):
            return answer
        return None
    effects = answer.get("effects")
    if set(answer) != {"schema", "status", "effects"} or not isinstance(effects, dict):
        return None
    fields = cast(dict[str, object], effects)
    required = {"calls", "egress", "files", "writes"}
    if effects_seen.child_programs:
        required.add("processes")
    if effects_seen.environment_reads:
        required.add("environment")
    if set(fields) != required:
        return None
    states = tuple(fields.values())
    if any(value not in ("unknown", "unobserved", "matched", "undeclared") for value in states):
        return None
    if "undeclared" in states:
        expected = "review"
    elif "matched" in states:
        expected = "compared"
    else:
        expected = "unknown"
    return answer if answer["status"] == expected else None


def compare_runtime_effects(
    package: PackageSummary,
    scan: PackageMeasurement,
    observation: PackageMeasurement,
    effects: ObservedEffects,
    *,
    complete: tuple[Category, ...] = (),
    release_targets: dict[str, object] | None = None,
) -> dict[str, object] | None:
    """Compare one action locally. Only mark exhaustively parsed exact declarations complete.

    A trusted host must supply the package summary for the measured scan and the bytes
    it actually launched. This API provides no attestation or permission to execute.
    """
    # Send empty lists during preflight too. Older readers reject the new
    # fields before the collector opens a session for an extended manifest.
    activity: dict[str, tuple[str, ...]] = {}
    if effects.child_programs or (release_targets and "subprocesses" in release_targets):
        activity["childPrograms"] = effects.child_programs
    if effects.environment_reads or (release_targets and "environmentVariables" in release_targets):
        # Bound JSON expansion without making an escaped key look portable.
        # A question mark is never an exact variable declaration.
        names = effects.environment_reads
        if len(names) > 256 or any(
            not name or "=" in name or "\x00" in name or len(name.encode("utf-8", "replace")) > 128 for name in names
        ):
            return None
        activity["environmentReads"] = tuple(
            name if name.isascii() and name.isprintable() and '"' not in name and "\\" not in name else "?"
            for name in names
        )
    answer = runtime_answer(
        "native-scanner-runtime-comparison-v1",
        "scanner-runtime-comparison",
        {
            "schema": _SCHEMA,
            # Older native v1 readers require this constant on the wire.
            "enabled": True,
            "scan": scan.binding(),
            "observation": observation.binding(),
            "declarations": package.declared_capabilities,
            "complete": complete,
            **({"releaseTargets": release_targets} if release_targets is not None else {}),
            "toolResponses": effects.tool_responses,
            "connections": effects.connections,
            "fileReads": effects.file_reads,
            "fileWrites": effects.file_writes,
            "writeConfirmed": effects.write_confirmed,
            **activity,
        },
        output_limit=1024,
        timeout_seconds=5,
        bounded_input=True,
    )
    return _checked_reply(answer, effects)


async def compare_disposable_write(
    open_local_session: Callable[[Path], AbstractAsyncContextManager[WriteSession]],
    package: PackageSummary,
    scan: PackageMeasurement,
    *,
    launched_revision: str | None,
    launched_bytes: bytes,
    complete: tuple[Category, ...] = (),
    allow_disposable_write: bool = False,
    dry_run: bool = False,
) -> tuple[WriteOutcome, dict[str, object] | None]:
    """Check a trusted local fixture. Neither its temporary path nor its reply leaves the probe."""
    if allow_disposable_write is not True or type(dry_run) is not bool:
        return "unavailable", None
    started = int(time.time())
    observation = PackageMeasurement(launched_revision, launched_bytes, started, started + 86400)
    # Reject stale or unrelated inputs before opening a session. Recheck after
    # shutdown too, since the scan can expire during the probe.
    before = compare_runtime_effects(package, scan, observation, ObservedEffects(), complete=complete)
    if before is None or before["status"] == "unavailable":
        return "unavailable", before
    if before["status"] != "unknown" or before["effects"] != {
        category: "unobserved" for category in ("calls", "egress", "files", "writes")
    }:
        return "unavailable", None
    outcome = await verify_disposable_write(
        open_local_session, allow_disposable_write=allow_disposable_write, dry_run=dry_run
    )
    # Only normal mode confirms the challenge bytes before reporting extra
    # entries. A dry run can report a change even after losing the response.
    confirmed = outcome == "verified" or (outcome == "unexpected-write" and not dry_run)
    replied = confirmed or outcome in {"observed-no-op", "false-success"}
    effects = ObservedEffects(
        tool_responses=("write_file",) if replied else (),
        write_confirmed=confirmed,
    )
    return outcome, compare_runtime_effects(
        package,
        scan,
        observation,
        effects,
        complete=complete,
    )
