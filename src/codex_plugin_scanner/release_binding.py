"""Opt-in Git release comparison for independently pinned, trusted MCP fixtures."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .capabilities import extract_declared_capabilities
from .ecosystems.types import Ecosystem, NormalizedPackage
from .guard.mdm.runtime_request import runtime_answer
from .mcp_write_verification import WriteOutcome
from .models import PackageSummary
from .runtime_comparison import Category, PackageMeasurement, compare_disposable_write

if TYPE_CHECKING:
    from mcp import ClientSession

_SCHEMA = "guard.scanner-release-binding.v1"


@dataclass(frozen=True, slots=True, repr=False)
class ReleaseSource:
    """Raw Git commit body and complete ordinary text files, without checkout transformations."""

    commit: str
    files: tuple[tuple[str, str], ...]


def _measure(source: ReleaseSource, revision: str, max_age_hours: int = 24) -> PackageMeasurement | None:
    # Reject ambiguous frames before joining. Native validation reconstructs
    # the Git tree, checks paths and verifies the full pinned commit ID.
    started = int(time.time())
    if type(source) is not ReleaseSource or type(source.files) is not tuple:
        return None
    if type(source.commit) is not str or len(source.commit) > 65536 or not 0 < len(source.files) <= 2048:
        return None
    size = 0
    for item in source.files:
        if type(item) is not tuple or len(item) != 2:
            return None
        path, content = item
        if type(path) is not str or type(content) is not str:
            return None
        size += len(path) + len(content) + 2
        if size > 4 * 1024 * 1024 or "\0" in path or "\0" in content:
            return None
    snapshot = "".join(f"{path}\0{body}\0" for path, body in sorted(source.files))
    measurement = PackageMeasurement(revision, snapshot.encode("utf-8"), started, started + max_age_hours * 3600)
    request = json.dumps(
        {"schema": _SCHEMA, "revision": revision, "commit": source.commit, "snapshot": snapshot},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    if len(request.encode("utf-8")) > 4 * 1024 * 1024:
        return None
    answer = runtime_answer(
        "native-scanner-release-binding-v1",
        "scanner-release-binding",
        request,
        output_limit=512,
        timeout_seconds=5,
        bounded_input=True,
    )
    expected = {"schema": _SCHEMA, "revision": revision, "sha256": measurement.binding()["measuredSha256"]}
    return measurement if answer == expected else None


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("ambiguous declaration")
    return result


def _declarations(source: ReleaseSource, manifest: str) -> tuple[PackageSummary, tuple[Category, ...]] | None:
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
    if not name.strip() or not isinstance(server, dict) or server.keys() - {"command", "args", "tools", "write"}:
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
    if type(write) is bool and write == ("side_effects:write" in labels):
        complete.append("writes")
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
    if enabled is not True or allow_disposable_write is not True:
        return "unavailable", None
    if (
        type(revision) is not str
        or len(revision) not in (40, 64)
        or type(dry_run) is not bool
        or type(manifest) is not str
        or type(runtime_max_age_hours) is not int
        or not 1 <= runtime_max_age_hours <= 24
    ):
        return "unavailable", None
    try:
        source = read_scan_source()
        scan = await asyncio.to_thread(_measure, source, revision, runtime_max_age_hours)
        if scan is None or (parsed := _declarations(source, manifest)) is None:
            return "unavailable", None
        package, complete = parsed
        launched = read_launch_source()
        launch = await asyncio.to_thread(_measure, launched, revision, runtime_max_age_hours)
        if launch is None or launch.package_bytes != scan.package_bytes:
            return "unavailable", None
    except (OSError, RuntimeError, TypeError, ValueError):
        return "unavailable", None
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
