"""Opt-in Git release comparison for independently pinned, trusted MCP fixtures."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import TYPE_CHECKING

from .capabilities import extract_declared_capabilities
from .ecosystems.types import Ecosystem, NormalizedPackage
from .mcp_write_verification import WriteOutcome
from .models import PackageSummary
from .release_measurement import PackageMeasurement, ReleaseSource, _measure
from .runtime_comparison import Category, ObservedEffects, compare_disposable_write, compare_runtime_effects

if TYPE_CHECKING:
    from mcp import ClientSession


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("ambiguous declaration")
    return result


def _exact_paths(value: object, operation: str, labels: tuple[str, ...]) -> bool:
    if not isinstance(value, list) or len(value) > 256:
        return False
    for path in value:
        if not isinstance(path, str) or not re.fullmatch(r"[A-Za-z0-9_./-]{1,256}", path):
            return False
        if any(part in {"", ".", ".."} for part in path.split("/")):
            return False
        digest = hashlib.sha256(path.encode()).hexdigest()
        if f"file_paths:{operation}:{digest}" not in labels:
            return False
    return len(set(value)) == len(value)


def _exact_origin(value: object) -> bool:
    if not isinstance(value, str) or len(value) > 180:
        return False
    match = re.fullmatch(r"(https|tcp)://([a-z0-9.-]+):([1-9][0-9]{0,4})", value)
    if not match or int(match[3]) > 65535:
        return False
    parts = match[2].split(".")
    if all(part.isdigit() for part in parts):
        return len(parts) == 4 and all(str(int(part)) == part and int(part) <= 255 for part in parts)
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", parts[-1]):
        return False
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in parts)


def _valid_effects(value: ObservedEffects) -> bool:
    if type(value) is not ObservedEffects or type(value.write_confirmed) is not bool:
        return False
    groups = (value.connections, value.tool_responses, value.file_reads, value.file_writes)
    if any(type(group) is not tuple or len(group) > 256 for group in groups):
        return False
    if any(type(item) is not str for group in groups for item in group):
        return False
    return (
        all(_exact_origin(item) for item in value.connections)
        and all(re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name) for name in value.tool_responses)
        and all(re.fullmatch(r"[a-f0-9]{64}", item) for item in (*value.file_reads, *value.file_writes))
    )


def _declarations(
    source: ReleaseSource, manifest: str, *, targets: bool = False
) -> tuple[PackageSummary, tuple[Category, ...]] | None:
    """Use the scanner's parser and limit negative claims to explicit, unambiguous fields."""
    if manifest.rsplit("/", 1)[-1] not in {"server.json", "mcp.json", ".mcp.json"}:
        return None
    raw = dict(source.files).get(manifest)
    if not raw or len(raw) > 256 * 1024:
        return None
    config = json.loads(raw, object_pairs_hook=_unique_members)
    if not isinstance(config, dict) or set(config) != {"mcpServers"}:
        return None
    servers = config["mcpServers"]
    if not isinstance(servers, dict) or len(servers) != 1:
        return None
    name, server = next(iter(servers.items()))
    allowed = {"command", "args", "tools", "write"}
    if targets:
        allowed.update(("read", "endpoints"))
    if not name.strip() or not isinstance(server, dict) or server.keys() - allowed:
        return None
    command = server.get("command")
    args = server.get("args", [])
    if not isinstance(command, str) or not command.strip() or not isinstance(args, list):
        return None
    if not all(isinstance(arg, str) for arg in args):
        return None
    path = Path(manifest)
    normalized = NormalizedPackage(
        Ecosystem.MCP,
        "mcp-server",
        path.parent,
        manifest_path=path,
        components={"mcp_servers": (name,), "mcp_files": (path.name,)},
        raw_manifest=config,
    )
    labels = extract_declared_capabilities((normalized,))
    # The extractor caps output here. A full list may hide declarations.
    if len(labels) >= 512:
        return None
    package = PackageSummary("mcp", "mcp-server", ".", declared_capabilities=labels)
    complete: list[Category] = []
    tools = server.get("tools")
    if (
        isinstance(tools, list)
        and all(
            isinstance(tool, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", tool) and f"tools:{tool}" in labels
            for tool in tools
        )
        and len(set(tools)) == len(tools)
    ):
        complete.append("calls")
    write = server.get("write")
    exact_writes = targets and _exact_paths(write, "write", labels)
    if (type(write) is bool or exact_writes) and bool(write) == ("side_effects:write" in labels):
        complete.append("writes")
    if exact_writes and _exact_paths(server.get("read"), "read", labels):
        complete.append("files")
    endpoints = server.get("endpoints")
    if (
        isinstance(endpoints, list)
        and len(endpoints) <= 256
        and all(_exact_origin(origin) and f"network_destinations:{origin}" in labels for origin in endpoints)
        and len(set(endpoints)) == len(endpoints)
    ):
        complete.append("egress")
    return package, tuple(complete)


def _write_receipt(
    scan: PackageMeasurement,
    manifest: str,
    outcome: WriteOutcome,
    comparison: dict[str, object] | None,
    dry_run: bool,
) -> bytes | None:
    """Emit only after actual challenge readback and a fresh, complete comparison."""
    if dry_run or outcome not in {"verified", "unexpected-write"} or not comparison:
        return None
    effects = comparison.get("effects")
    if not isinstance(effects, dict) or comparison.get("status") not in {"review", "compared"}:
        return None
    writes = effects.get("writes")
    calls = effects.get("calls")
    if writes not in {"matched", "undeclared"} or calls not in {"matched", "undeclared", "unknown"}:
        return None
    observed = int(time.time())
    if not scan.captured_at <= observed < scan.expires_at:
        return None
    # The observer signs these exact bytes outside the sandbox. A caller
    # cannot establish origin by forwarding this document on its own.
    payload = {
        "schema": "guard.scanner-write-observation.v1",
        "sourceRevision": scan.revision,
        "snapshotSha256": scan.binding()["measuredSha256"],
        "manifestPathSha256": hashlib.sha256(manifest.encode()).hexdigest(),
        "capturedAt": scan.captured_at,
        "observedAt": observed,
        "expiresAt": scan.expires_at,
        "basis": "disposable-readback",
        "outcome": outcome,
        "calls": calls,
        "writes": writes,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")


async def _bind_release(
    revision: str,
    manifest: str,
    read_scan_source: Callable[[], ReleaseSource],
    read_launch_source: Callable[[], ReleaseSource],
    runtime_max_age_hours: int,
    *,
    targets: bool = False,
) -> tuple[PackageSummary, tuple[Category, ...], PackageMeasurement, ReleaseSource, PackageMeasurement] | None:
    if (
        type(revision) is not str
        or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", revision)
        or type(manifest) is not str
        or type(runtime_max_age_hours) is not int
        or not 1 <= runtime_max_age_hours <= 24
    ):
        return None
    try:
        source = read_scan_source()
        scan = await asyncio.to_thread(_measure, source, revision, runtime_max_age_hours)
        if scan is None or (parsed := _declarations(source, manifest, targets=targets)) is None:
            return None
        launched = read_launch_source()
        launch = await asyncio.to_thread(_measure, launched, revision, runtime_max_age_hours)
        if launch is None or launch.package_bytes != scan.package_bytes:
            return None
    except (OSError, RuntimeError, TypeError, ValueError, RecursionError):
        return None
    return (*parsed, scan, launched, launch)


async def compare_release_effects(
    *,
    revision: str,
    manifest: str,
    read_scan_source: Callable[[], ReleaseSource],
    read_launch_source: Callable[[], ReleaseSource],
    observe: Callable[[ReleaseSource, str], Awaitable[ObservedEffects]],
    enabled: bool = False,
    runtime_max_age_hours: int = 24,
) -> dict[str, object] | None:
    """Compare one trusted host observation. No report, manifest or tool can supply the collector."""
    if enabled is not True:
        return None
    bound = await _bind_release(
        revision, manifest, read_scan_source, read_launch_source, runtime_max_age_hours, targets=True
    )
    if bound is None:
        return None
    package, complete, scan, launched, launch = bound
    before = await asyncio.to_thread(
        compare_runtime_effects, package, scan, launch, ObservedEffects(), complete=complete, enabled=True
    )
    if (
        not before
        or before.get("status") != "unknown"
        or before.get("effects") != {category: "unobserved" for category in ("calls", "egress", "files", "writes")}
    ):
        return None
    try:
        effects = await observe(launched, manifest)
    except Exception:
        # Collector errors can contain local targets or private tool data.
        return None
    if not _valid_effects(effects):
        return None
    return await asyncio.to_thread(
        compare_runtime_effects, package, scan, launch, effects, complete=complete, enabled=True
    )


async def compare_release_write(
    *,
    revision: str,
    manifest: str,
    read_scan_source: Callable[[], ReleaseSource],
    read_launch_source: Callable[[], ReleaseSource],
    open_isolated_session: Callable[[ReleaseSource, str, Path], AbstractAsyncContextManager[ClientSession]],
    enabled: bool = False,
    allow_disposable_write: bool = False,
    dry_run: bool = False,
    record_observation: Callable[[bytes], None] | None = None,
    runtime_max_age_hours: int = 24,
) -> tuple[WriteOutcome, dict[str, object] | None]:
    """Check two independently acquired snapshots before entering a trusted test session.

    The host pins the revision independently, selects the manifest and runs exactly
    the supplied launch bytes in isolation. No command from the manifest is run here.
    The result is local evidence only. Never accept a session factory from a package.
    """
    if enabled is not True or allow_disposable_write is not True or type(dry_run) is not bool:
        return "unavailable", None
    bound = await _bind_release(revision, manifest, read_scan_source, read_launch_source, runtime_max_age_hours)
    if bound is None:
        return "unavailable", None
    package, complete, scan, launched, launch = bound
    outcome, comparison = await compare_disposable_write(
        lambda work: open_isolated_session(launched, manifest, work),
        package,
        scan,
        launched_revision=revision,
        launched_bytes=launch.package_bytes,
        complete=complete,
        enabled=True,
        allow_disposable_write=True,
        dry_run=dry_run,
    )
    if record_observation is not None:
        receipt = _write_receipt(scan, manifest, outcome, comparison, dry_run)
        if receipt is not None:
            record_observation(receipt)
    return outcome, comparison
