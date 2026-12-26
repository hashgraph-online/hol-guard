"""Prove ordered command evidence survives shutdown and restart of an installed native wheel."""

from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import os
import re
import socket
import sqlite3
import sys
import tempfile
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from itertools import pairwise
from pathlib import Path
from types import ModuleType
from typing import NamedTuple, cast
from zipfile import ZipFile

StoredRow = tuple[tuple[str, object], ...]


class ActivityRow(NamedTuple):
    activity_id: str
    occurred_at: str
    harness: str
    hook_phase: str
    execution_status: str
    proof_level: str
    key_id: str
    digest: str
    activity: StoredRow
    related: tuple[tuple[str, tuple[StoredRow, ...]], ...]


RequestHandle = tuple[str, str]
_ROOT = Path(__file__).resolve().parents[2]
_LOOPBACK_ONLY = "HOL_GUARD_TEST_LOOPBACK_EGRESS_ONLY"


def require(condition: bool, code: str) -> None:
    if not condition:
        raise RuntimeError(f"installed_evidence_lifecycle_failed: {code}")


def _loopback_host(host: object) -> bool:
    if host is None:
        return True
    value = host.decode("ascii", "replace") if isinstance(host, bytes) else str(host)
    if value in {"", "localhost"}:
        return True
    try:
        return ipaddress.ip_address(value.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _reject_external_python_socket(event: str, args: tuple[object, ...], attempts: list[str]) -> None:
    # An audit hook covers the actual library host in this process; Unix sockets
    # and loopback requests remain real. Native subprocesses are not sandboxed
    # by Python auditing; daemon workers are disabled and native supply-chain
    # exchanges carry the restrictive loopback environment flag independently.
    if event in {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex", "socket.gethostbyaddr"}:
        remote = not args or not _loopback_host(args[0])
    elif event in {"socket.connect", "socket.sendto", "socket.sendmsg"}:
        if len(args) < 2 or not isinstance(args[0], socket.socket):
            return
        address = args[1]
        remote = (
            args[0].family in {socket.AF_INET, socket.AF_INET6}
            and isinstance(address, tuple)
            and bool(address)
            and not _loopback_host(address[0])
        )
    else:
        return
    if remote:
        attempts.append(event)
        raise ConnectionRefusedError("installed evidence lifecycle external Python socket")


def _expected_source(actual: object, expected: str) -> None:
    require(re.fullmatch(r"[0-9a-f]{40}", expected) is not None, "invalid_expected_source")
    require(actual == expected, "unexpected_wheel_source")


# Stable, immutable activity evidence. Daily rollups and maintenance cursors
# may legitimately advance during a restart and are not per-request evidence.
_RELATED_READS = (
    ("correlations", "select * from command_activity_correlations where activity_id=? order by kind"),
    ("matches", "select * from command_activity_matches where activity_id=? order by ordinal"),
    ("effects", "select * from command_activity_match_effects where activity_id=? order by ordinal,effect_class"),
    ("invocation", "select * from command_activity_invocation where activity_id=?"),
    ("feedback", "select * from command_activity_feedback where activity_id=?"),
    ("shadow", "select * from command_activity_shadow_evaluations where activity_id=?"),
)
_RECEIPT_READS = (
    ("runtime_receipt", "select * from runtime_receipts where receipt_id=?"),
    ("runtime_envelope", "select * from runtime_receipt_envelopes where receipt_id=?"),
    ("native_receipt", "select * from native_hook_decision_receipts where decision_id=?"),
)


def _stored(row: sqlite3.Row) -> StoredRow:
    # Include labels and values for every column, even nullable fields. Never
    # print the snapshot: the fixture needs equality, not raw evidence output.
    return tuple((name, row[name]) for name in row.keys())


def ordered_activity(db: Path, expected: tuple[RequestHandle, ...]) -> tuple[ActivityRow, ...]:
    """Read one consistent read-only snapshot; never run a repair-capable accessor."""
    rows: list[ActivityRow] = []
    with closing(sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("begin")
        activity = connection.execute("select * from command_activity order by occurred_at,activity_id").fetchall()
        # Fixed vocabulary only: how each stored row ended, never what it ran.
        found = ",".join(f"{row['hook_phase']}:{row['execution_status']}" for row in activity)
        require(len(activity) == len(expected), f"activity_count expected={len(expected)} found={found}")
        activity_ids = [row["activity_id"] for row in activity]
        require(len(set(activity_ids)) == len(expected), "duplicate_activity_id")
        require(all(isinstance(value, str) and bool(value) for value in activity_ids), "invalid_activity_id")
        for row in activity:
            related = tuple(
                (name, tuple(_stored(entry) for entry in connection.execute(query, (row["activity_id"],))))
                for name, query in _RELATED_READS
            )
            requests = [dict(entry) for entry in related[0][1] if dict(entry).get("kind") == "request"]
            require(len(requests) == 1, f"request_order_or_identity found={found}")
            request = requests[0]
            require(request.get("harness") == row["harness"], f"request_order_or_identity found={found}")
            receipt_id = row["receipt_id"]
            if receipt_id is not None:
                related += tuple(
                    (name, tuple(_stored(entry) for entry in connection.execute(query, (receipt_id,))))
                    for name, query in _RECEIPT_READS
                )
            rows.append(
                ActivityRow(
                    row["activity_id"],
                    row["occurred_at"],
                    row["harness"],
                    row["hook_phase"],
                    row["execution_status"],
                    row["proof_level"],
                    cast(str, request["key_id"]),
                    cast(str, request["digest"]),
                    _stored(row),
                    related,
                )
            )
    require(
        all(row[2:6] == ("claude-code", "post_success", "confirmed_success", "post_hook") for row in rows),
        f"unconfirmed_or_wrong_activity found={found}",
    )
    require(tuple((row.key_id, row.digest) for row in rows) == expected, f"request_order_or_identity found={found}")
    times = [datetime.fromisoformat(row.occurred_at.replace("Z", "+00:00")) for row in rows]
    require(all(value.utcoffset() == timezone.utc.utcoffset(None) for value in times), "non_utc_timestamp")
    require(all(left < right for left, right in pairwise(times)), "timestamp_order")
    return tuple(rows)


def require_prior_unchanged(first: tuple[ActivityRow, ...], final: tuple[ActivityRow, ...]) -> None:
    require(final[: len(first)] == first, "prior_evidence_changed")


def _load_probe() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "hol_guard_evidence_lifecycle_base", Path(__file__).with_name("probe_native_default_auto.py")
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("installed_evidence_lifecycle_failed: probe_missing")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _installed_identity(wheel: Path, probe: ModuleType, expected_source_sha: str) -> tuple[Path, str, str]:
    import codex_plugin_scanner

    require(os.environ.get(_LOOPBACK_ONLY) == "1", "loopback_flag_missing")
    require(
        not probe.proof_environment_violations(
            {key: value for key, value in os.environ.items() if key != _LOOPBACK_ONLY}
        ),
        "unexpected_proof_environment",
    )
    package = Path(codex_plugin_scanner.__file__).resolve().parent
    require(package.is_relative_to(Path(sys.prefix).resolve()), "not_installed_package")
    with ZipFile(wheel) as archive:
        # Compare the actual installed Python package, not merely its version.
        entries = {
            name.removeprefix("codex_plugin_scanner/")
            for name in archive.namelist()
            if name.startswith("codex_plugin_scanner/") and name.endswith(".py")
        }
        require(bool(entries), "wheel_package_missing")
        installed = {path.relative_to(package).as_posix() for path in package.rglob("*.py")}
        require(installed == entries, "wheel_module_inventory")
        require(
            all((package / name).read_bytes() == archive.read(f"codex_plugin_scanner/{name}") for name in entries),
            "wheel_module_bytes",
        )
        manifest_bytes = archive.read("codex_plugin_scanner/_native/runtime-manifest.json")
    require((package / "_native/runtime-manifest.json").read_bytes() == manifest_bytes, "wheel_manifest_bytes")
    expected = cast(dict[str, object], json.loads(manifest_bytes))
    _expected_source(expected.get("source_sha"), expected_source_sha)
    status, identity, capabilities = probe._probe_native_identity()
    manifest = status.manifest
    require(manifest is not None, "runtime_manifest_missing")
    require(identity.path.resolve() == (package / "_native/hol-guard-runtime").resolve(), "runtime_not_bundled")
    require(identity.sha256 == manifest.runtime_sha256 == expected["runtime_sha256"], "runtime_sha_mismatch")
    require(capabilities.build_sha == manifest.source_sha == expected["source_sha"], "runtime_source_mismatch")
    require(capabilities.runtime_version == manifest.package_version, "runtime_version_mismatch")
    return cast(Path, identity.path), cast(str, capabilities.build_sha), cast(str, identity.sha256)


def _request_handles(guard_home: Path, ids: tuple[str, ...]) -> tuple[RequestHandle, ...]:
    from tests.python_oracles.command_activity_correlation import (
        derive_proven_request_correlation,
        load_existing_installation_correlation_key,
    )

    key = load_existing_installation_correlation_key(guard_home)
    if key is None:
        raise RuntimeError("installed_evidence_lifecycle_failed: correlation_key_missing")
    result: list[RequestHandle] = []
    for request_id in ids:
        handle = derive_proven_request_correlation(
            harness="claude-code", event="PostToolUse", payload={"tool_use_id": request_id}, key=key
        )
        if handle is None:
            raise RuntimeError("installed_evidence_lifecycle_failed: request_handle_missing")
        result.append((handle.key_id, handle.digest))
    return tuple(result)


def _require_resident_routes(routes: object, expected: int) -> None:
    if (
        isinstance(routes, dict)
        and routes.get("native_resident") == expected
        and all(type(value) is int and value >= 0 for value in routes.values())
        and sum(routes.values()) == expected
    ):
        return
    # The route inventory is a fixed diagnostic vocabulary, not hook input.
    # Never print unknown keys, arbitrary values, or a response payload.
    if not isinstance(routes, dict):
        raise RuntimeError("installed_evidence_lifecycle_failed: non_resident_or_missing_route inventory=invalid")

    def count(key: str) -> str:
        if key not in routes:
            return "missing"
        value = routes[key]
        if type(value) is not int or value < 0:
            return "invalid"
        return str(value) if value <= expected else "over_expected"

    known = ("native_resident", "native_oneshot", "native_fail_safe", "native_degraded", "python_semantic")
    detail = " ".join(f"{key}={count(key)}" for key in known)
    unknown = "present" if any(key not in known for key in routes) else "absent"
    raise RuntimeError(
        f"installed_evidence_lifecycle_failed: non_resident_or_missing_route "
        f"expected={expected} {detail} unknown_route={unknown}"
    )


def _requested_stop_record(guard_home: Path, pid: int, previous: frozenset[Path]) -> bool:
    """Find a fresh journal record made by this generation's POSIX signal watcher."""
    if pid <= 0:
        return False
    directory = guard_home / "daemon-lifecycle"
    for path in directory.glob(f"*-{pid:010d}-*.json"):
        if path in previous:
            continue
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if (
            isinstance(record, dict)
            and type(record.get("pid")) is int
            and record["pid"] == pid
            and record.get("event") == "exiting"
            and record.get("reason") == "signal_term"
        ):
            return True
    return False


def _run_generation(
    probe: ModuleType,
    runtime: Path,
    root: Path,
    guard_home: Path,
    workspace: Path,
    ids: tuple[str, ...],
) -> None:
    # New host and resident on the same on-disk Guard home; no test oracle or
    # forced native mode, no actual shell execution and no user configuration.
    daemon = probe.GuardDaemonServer(
        probe.GuardStore(guard_home, allow_system_keyring=False), host="127.0.0.1", port=0, home_dir=root
    )
    ack = guard_home / "native-runtime/direct-lane/ack.json"
    # Capture names before startup, not between the final hook and shutdown.
    previous_lifecycle = frozenset((guard_home / "daemon-lifecycle").glob("*.json"))
    metrics = None
    completed = False
    try:
        daemon.start()
        # The daemon constructs the cached worker asynchronously. Accessing
        # the property concurrently can capture a different metrics recorder.
        require(daemon.wait_for_hook_worker(), "hook_worker_not_ready")
        worker = daemon._server.hook_worker
        prepared = worker.prepare_workspace_policy(workspace, deadline=time.monotonic() + 20.0)
        require(prepared is not None, "workspace_not_ready")
        metrics = worker.metrics
        for request_id in ids:
            for event in ("PreToolUse", "PostToolUse"):
                payload: dict[str, object] = {
                    "hook_event_name": event,
                    "tool_use_id": request_id,
                    "tool_name": "Bash",
                    "tool_input": {"command": "printf guard"},
                }
                if event == "PostToolUse":
                    payload["tool_response"] = [{"type": "text", "text": "guard"}]
                    payload["exit_code"] = 0
                answer = probe._installed_hook_request(daemon, guard_home, workspace, "claude-code", event, payload)
                require(isinstance(answer, dict) and probe.is_allowed(event, answer), f"{event}_not_allowed")
        # No writer stats polling or evidence reads before stopping. In
        # particular, this does not wait for the final post-tool ACK.
        completed = True
    finally:
        try:
            daemon.stop()
            retired = daemon._finish_service()
            if completed:
                require(daemon.requested_stop_completed, "daemon_requested_stop_not_completed")
                require(
                    _requested_stop_record(guard_home, daemon.native_pid, previous_lifecycle), "daemon_stop_record_missing"
                )
                require(retired, "daemon_or_library_not_retired")
                require(not ack.exists(), "publisher_ack_not_retired")
        finally:
            probe._stop_native_runtime(runtime, guard_home)
    require(not probe._native_state_files(guard_home), "resident_generation_not_retired")
    require(metrics is not None, "route_metrics_missing")
    # Account for every completed request after teardown, not only successful
    # replies; a fallback must not produce a pass.
    snapshot = cast(dict[str, object], metrics.snapshot())
    routes = cast(dict[str, int], snapshot.get("routes"))
    _require_resident_routes(routes, 2 * len(ids))


def main(wheel: Path, expected_source_sha: str) -> dict[str, object]:
    require(os.name == "posix", "unsupported_platform")
    require(bool(sys.flags.isolated) and sys.prefix != sys.base_prefix, "isolated_wheel_venv_required")
    require(os.environ.get(_LOOPBACK_ONLY) == "1", "loopback_flag_missing")
    require(
        not any(key.startswith(("HOL_GUARD_", "GUARD_")) and key != _LOOPBACK_ONLY for key in os.environ),
        "unexpected_guard_override",
    )
    wheel = wheel.resolve(strict=True)
    _expected_source(expected_source_sha, expected_source_sha)
    initial_environment = dict.fromkeys(os.environ, "")
    # Some hosted Python builds require their own libpython loader path for
    # spawned interpreters. Retain only paths inside this interpreter install.
    prefixes = (Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve())
    loader_environment: dict[str, str] = {}
    for name in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
        value = os.environ.get(name, "")
        if value and all(
            Path(part).is_absolute() and any(Path(part).resolve().is_relative_to(prefix) for prefix in prefixes)
            for part in value.split(os.pathsep)
        ):
            loader_environment[name] = value
    attempts: list[str] = []
    sys.addaudithook(lambda event, args: _reject_external_python_socket(event, args, attempts))
    # Keep Unix native sockets short and choose a home with no user state.
    with tempfile.TemporaryDirectory(prefix="hg-evidence-", dir="/tmp") as temporary:
        root = Path(temporary).resolve()
        # This is a standalone CLI: pass no inherited credentials, proxy,
        # CLI configuration or user tool-home overrides to either process.
        os.environ.clear()
        os.environ.update(
            PATH=os.pathsep.join((str(Path(sys.executable).parent), "/usr/bin", "/bin", "/usr/sbin", "/sbin")),
            HOME=str(root),
            USERPROFILE=str(root),
            TZ="UTC",
            XDG_RUNTIME_DIR=str(root / "xdg-runtime"),
            XDG_CONFIG_HOME=str(root / "config"),
            XDG_CACHE_HOME=str(root / "cache"),
            XDG_DATA_HOME=str(root / "data"),
            XDG_STATE_HOME=str(root / "state"),
            **{_LOOPBACK_ONLY: "1"},
            **loader_environment,
        )
        (root / "xdg-runtime").mkdir(mode=0o700)
        os.chdir(root)
        if str(_ROOT) not in sys.path:
            sys.path.append(str(_ROOT))
        probe = _load_probe()
        require(
            not probe.proof_environment_violations(
                {key: value for key, value in initial_environment.items() if key != _LOOPBACK_ONLY}
            ),
            "unexpected_inherited_proof_environment",
        )
        runtime, source_sha, runtime_sha256 = _installed_identity(wheel, probe, expected_source_sha)
        guard_home = root / "guard"
        workspace = root / "workspace"
        guard_home.mkdir(mode=0o700)
        workspace.mkdir(mode=0o700)
        ids = tuple("toolu_" + uuid.uuid4().hex for _ in range(3))
        _run_generation(probe, runtime, root, guard_home, workspace, ids[:2])
        first_handles = _request_handles(guard_home, ids[:2])
        first = ordered_activity(guard_home / "guard.db", first_handles)
        _run_generation(probe, runtime, root, guard_home, workspace, ids[2:])
        handles = _request_handles(guard_home, ids)
        require(handles[:2] == first_handles, "correlation_key_changed")
        final = ordered_activity(guard_home / "guard.db", handles)
        require_prior_unchanged(first, final)
        repeated_runtime, repeated_source, repeated_sha = _installed_identity(wheel, probe, expected_source_sha)
        require(
            (repeated_runtime, repeated_source, repeated_sha) == (runtime, source_sha, runtime_sha256),
            "runtime_changed",
        )
        require(not attempts, "external_python_socket_attempt")
    return {
        "source_sha": source_sha,
        "runtime_sha256": runtime_sha256,
        "first_shutdown": 2,
        "second_shutdown": 3,
        "native_resident_requests": 6,
        "ordered_evidence": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--expected-source-sha", required=True)
    args = parser.parse_args()
    print(json.dumps(main(args.wheel, args.expected_source_sha), sort_keys=True))
