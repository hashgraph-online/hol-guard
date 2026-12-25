"""Installed-wheel proof for normalized native hook ingress defaults."""

# The probe deliberately adds the repository root to sys.path so that it can
# validate the installed package against the checked-in ownership contract.
# ruff: noqa: E402

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import cast

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.append(str(_REPO_ROOT))

import codex_plugin_scanner
from codex_plugin_scanner.guard.native_resident_client import (
    close_native_residents,
    native_resident_client_failure_code,
)
from codex_plugin_scanner.guard.native_runtime import (
    NativeRuntimeCapabilities,
    NativeRuntimeHealthSnapshot,
    NativeRuntimeIdentity,
    NativeRuntimeStatus,
    native_mode,
    native_runtime_health,
    native_runtime_status,
)
from codex_plugin_scanner.guard.store import GuardStore
from scripts.native_probe_home_cleanup import clean_up_released_folder
from scripts.native_probe_receipts import (
    installed_route_identities,
    receipt_corpus_is_complete,
    verify_installed_route_identities,
    wait_for_receipt_corpus,
    wait_for_route_corpus,
)
from scripts.native_resident_stop_bound import RESIDENT_STOP_TIMEOUT_SECONDS
from scripts.native_slo_adapter import is_allowed
from scripts.native_slo_contract import MAX_READINESS_P95_MS, proof_environment_violations

# Loaded by path like the hook client: when a script under `scripts/` loads
# this probe, `scripts/ci` shadows the top-level `ci` package.
_POST_TOOL_REVIEW_SPEC = importlib.util.spec_from_file_location(
    "hol_guard_post_tool_review",
    Path(__file__).with_name("post_tool_review.py"),
)
if _POST_TOOL_REVIEW_SPEC is None or _POST_TOOL_REVIEW_SPEC.loader is None:
    raise RuntimeError("native_default_auto_probe_failed: PostToolUse review client could not be loaded")
_POST_TOOL_REVIEW_MODULE = importlib.util.module_from_spec(_POST_TOOL_REVIEW_SPEC)
# Dataclasses resolve their annotations through sys.modules while the module loads.
sys.modules[_POST_TOOL_REVIEW_SPEC.name] = _POST_TOOL_REVIEW_MODULE
_POST_TOOL_REVIEW_SPEC.loader.exec_module(_POST_TOOL_REVIEW_MODULE)

# The daemon harness is loaded by path for the same reason: an installed
# dependency can own the top-level `ci` name, so `import ci.…` would miss it.
_DAEMON_HARNESS_SPEC = importlib.util.spec_from_file_location(
    "hol_guard_daemon_harness",
    _REPO_ROOT / "ci" / "guard_daemon_harness.py",
)
if _DAEMON_HARNESS_SPEC is None or _DAEMON_HARNESS_SPEC.loader is None:
    raise RuntimeError("native_default_auto_probe_failed: daemon harness could not be loaded")
_DAEMON_HARNESS_MODULE = importlib.util.module_from_spec(_DAEMON_HARNESS_SPEC)
sys.modules[_DAEMON_HARNESS_SPEC.name] = _DAEMON_HARNESS_MODULE
_DAEMON_HARNESS_SPEC.loader.exec_module(_DAEMON_HARNESS_MODULE)
GuardDaemonServer = _DAEMON_HARNESS_MODULE.GuardDaemonServer
review_post_tool_native = _POST_TOOL_REVIEW_MODULE.review_post_tool_native
HookReviewRequest = _POST_TOOL_REVIEW_MODULE.HookReviewRequest
_POLICY_SUPPORT_SPEC = importlib.util.spec_from_file_location(
    "hol_guard_native_policy_test_support",
    Path(__file__).with_name("native_policy_test_support.py"),
)
if _POLICY_SUPPORT_SPEC is None or _POLICY_SUPPORT_SPEC.loader is None:
    raise RuntimeError("native_default_auto_probe_failed: native policy test support could not be loaded")
_POLICY_SUPPORT_MODULE = importlib.util.module_from_spec(_POLICY_SUPPORT_SPEC)
sys.modules[_POLICY_SUPPORT_SPEC.name] = _POLICY_SUPPORT_MODULE
_POLICY_SUPPORT_SPEC.loader.exec_module(_POLICY_SUPPORT_MODULE)
native_policy_snapshot = _POLICY_SUPPORT_MODULE.native_policy_snapshot

_HOOK_CLIENT_SPEC = importlib.util.spec_from_file_location(
    "hol_guard_installed_hook_client",
    Path(__file__).with_name("installed_hook_client.py"),
)
if _HOOK_CLIENT_SPEC is None or _HOOK_CLIENT_SPEC.loader is None:
    raise RuntimeError("native_default_auto_probe_failed: installed hook client could not be loaded")
_HOOK_CLIENT_MODULE = importlib.util.module_from_spec(_HOOK_CLIENT_SPEC)
_HOOK_CLIENT_SPEC.loader.exec_module(_HOOK_CLIENT_MODULE)
_installed_hook_request = _HOOK_CLIENT_MODULE.installed_hook_request
hook_failure_detail = _HOOK_CLIENT_MODULE.hook_failure_detail


def _request(root: Path, text: str, request_id: str) -> HookReviewRequest:
    guard_home = root / "guard-home"
    guard_home.mkdir(mode=0o700, exist_ok=True)
    return HookReviewRequest(
        harness="claude-code",
        event_name="PostToolUse",
        payload={
            "hook_event_name": "PostToolUse",
            "tool_name": "Read",
            "tool_response": [{"type": "text", "text": text}],
        },
        payload_kind="inline",
        config_path=None,
        cwd=root,
        home_dir=root,
        guard_home=guard_home,
        source_scope="project",
        request_id=request_id,
    )


def _synthetic_github_token() -> str:
    return "".join(("gh", "p_", "c" * 30))


def _short_temp_parent() -> str | None:
    """Keep Unix resident socket paths below platform sun_path limits."""
    if os.name == "nt":
        return None
    candidate = Path("/tmp")
    if not candidate.is_dir() or not os.access(candidate, os.W_OK | os.X_OK):
        return None
    return str(candidate)


def _require(condition: bool, detail: object) -> None:
    """Fail the CI probe even when Python assertions are optimized out."""
    if not condition:
        raise RuntimeError(f"native_default_auto_probe_failed: {detail}")


def _permission_decision(response: Mapping[str, object]) -> str | None:
    specific = response.get("hookSpecificOutput")
    if not isinstance(specific, Mapping):
        return None
    value = specific.get("permissionDecision")
    return value if isinstance(value, str) else None


def _native_state_files(guard_home: Path) -> list[Path]:
    return list((guard_home / "native-runtime").glob("resident-v3-*/generation-*.json"))


def _stop_native_runtime(runtime: Path, guard_home: Path) -> None:
    # Join the scoped Python supervisor before the authenticated Rust stop.
    cleanup_error: OSError | RuntimeError | None = None
    try:
        contained = close_native_residents(guard_home)
    except (OSError, RuntimeError) as exc:
        contained = False
        cleanup_error = exc
    if _native_state_files(guard_home):
        try:
            if not _stop_native_process(runtime, guard_home):
                cleanup_error = cleanup_error or RuntimeError("native resident stop did not complete")
        except (OSError, RuntimeError) as exc:
            cleanup_error = cleanup_error or exc
    # The authenticated stop can release the child while the supervisor's
    # first bounded join is still unwinding its process handles.
    if cleanup_error is None and not contained:
        try:
            contained = close_native_residents(guard_home)
        except (OSError, RuntimeError) as exc:
            cleanup_error = exc
    if cleanup_error is not None:
        raise cleanup_error
    if not contained:
        raise RuntimeError("native resident containment did not complete")


def _stop_native_process(runtime: Path, guard_home: Path) -> bool:
    try:
        result = subprocess.run(
            (str(runtime), "resident-stop", "--state-dir", str(guard_home / "native-runtime")),
            check=False,
            capture_output=True,
            timeout=RESIDENT_STOP_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        print("native_default_auto_probe_cleanup_timeout", file=sys.stderr)
        return False
    if result.returncode == 0:
        return True
    # Rust maps the authenticated idempotent "no resident" result to exit 2;
    # accept it only with the exact documented error and no remaining state.
    if (
        result.returncode == 2
        and result.stderr.strip() == b"native_resident_stop_unavailable"
        and not _native_state_files(guard_home)
    ):
        return True
    print(
        f"native_default_auto_probe_cleanup_failed: returncode={result.returncode}",
        file=sys.stderr,
    )
    return False


def _ownership_routes() -> dict[str, dict[str, str]]:
    path = _REPO_ROOT / "docs/guard/contracts/hook-data-plane-ownership.v2.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    routes = payload.get("harness_routes") if isinstance(payload, dict) else None
    if not isinstance(routes, dict):
        raise RuntimeError("native_default_auto_probe_failed: ownership routes missing")
    decoded: dict[str, dict[str, str]] = {}
    for harness, route in routes.items():
        if not isinstance(harness, str) or not isinstance(route, dict):
            raise RuntimeError("native_default_auto_probe_failed: ownership route invalid")
        pre = route.get("pre_tool_use")
        post = route.get("post_tool_use")
        if not isinstance(pre, str) or not isinstance(post, str):
            raise RuntimeError("native_default_auto_probe_failed: ownership route incomplete")
        decoded[harness] = {"pre_tool_use": pre, "post_tool_use": post}
    return decoded


def _exercise_installed_routes(
    daemon: GuardDaemonServer,
    guard_home: Path,
    workspace: Path,
    routes: dict[str, dict[str, str]],
    route_receipts: list[dict[str, str]],
    reason_codes: dict[str, int],
) -> None:
    for harness, route in sorted(routes.items()):
        events: list[tuple[str, dict[str, object]]] = []
        if route["pre_tool_use"].startswith("installed_"):
            events.append(
                (
                    "PreToolUse",
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Bash",
                        "tool_input": {"command": "printf guard"},
                    },
                )
            )
        if route["post_tool_use"].startswith("installed_"):
            events.append(
                (
                    "PostToolUse",
                    {
                        "hook_event_name": "PostToolUse",
                        "tool_name": "Read",
                        "tool_response": [{"type": "text", "text": "guard baseline\n"}],
                    },
                )
            )
        for event, payload in events:
            try:
                response_payload = _installed_hook_request(daemon, guard_home, workspace, harness, event, payload)
            except TimeoutError as error:
                # Report the failed route without exposing tokens or replaying a possibly dispatched request.
                raise RuntimeError(f"installed hook transport timed out: harness={harness} event={event}") from error
            if response_payload is None:
                raise RuntimeError(f"empty response for {harness} {event}")
            _require(
                is_allowed(event, response_payload),
                hook_failure_detail(harness, event, response_payload),
            )
            reason = response_payload.get("reason_code")
            if isinstance(reason, str):
                reason_codes[reason] = reason_codes.get(reason, 0) + 1
            route_receipts.append({"harness": harness, "event": event, "route": "native_resident"})


def _exercise_mode_invariants(
    daemon: GuardDaemonServer,
    guard_home: Path,
    workspace: Path,
) -> dict[str, dict[str, object]]:
    mode_invariants: dict[str, dict[str, object]] = {}
    post_tool_payload: dict[str, object] = {
        "hook_event_name": "PostToolUse",
        "tool_name": "Read",
        "tool_response": [{"type": "text", "text": "mode invariant\n"}],
    }
    try:
        os.environ.pop("HOL_GUARD_NATIVE", None)
        baseline = _installed_hook_request(
            daemon, guard_home, workspace, "claude-code", "PostToolUse", dict(post_tool_payload)
        )
        if not isinstance(baseline, dict):
            raise RuntimeError(f"native_default_auto_probe_failed: invalid baseline response: {baseline}")
        for mode in ("off", "shadow"):
            os.environ["HOL_GUARD_NATIVE"] = mode
            response = _installed_hook_request(
                daemon, guard_home, workspace, "claude-code", "PostToolUse", dict(post_tool_payload)
            )
            if not isinstance(response, dict):
                raise RuntimeError(f"native_default_auto_probe_failed: invalid mode response: {response}")
            # Legacy values are accepted but resolve to auto: the native
            # resident must decide exactly as it does with the variable unset.
            # Current Claude PostToolUse contract: a non-blocking native
            # outcome carries ``policy_action`` (allow/warn) plus the
            # PostToolUse hook-specific envelope. It carries no ``continue``
            # (that key only appears on terminal block responses) and no
            # ``decision``; any block/stop key would mean the tool output was
            # refused rather than passed through.
            specific = response.get("hookSpecificOutput")
            _require(
                response.get("policy_action") in {"allow", "warn"}
                and isinstance(specific, dict)
                and specific.get("hookEventName") == "PostToolUse"
                and "decision" not in response
                and "continue" not in response
                and "stopReason" not in response
                and all(
                    response.get(key) == baseline.get(key)
                    for key in ("decision", "policy_action", "reason_code", "hookSpecificOutput")
                ),
                {"mode": mode, "response": response, "baseline": baseline},
            )
            mode_invariants[mode] = {
                "decision": response.get("decision"),
                "policy_action": response.get("policy_action"),
                "reason_code": response.get("reason_code"),
                "python_oracle": getattr(daemon._server.hook_worker, "test_oracle", None) is not None,
            }
            _require(mode_invariants[mode]["python_oracle"] is False, mode_invariants[mode])
    finally:
        os.environ.pop("HOL_GUARD_NATIVE", None)
    return mode_invariants


def _installed_hook_corpus(root: Path) -> dict[str, object]:
    guard_home = root / "hook-home"
    workspace = root / "hook-workspace"
    guard_home.mkdir(mode=0o700)
    workspace.mkdir(mode=0o700)
    store = GuardStore(guard_home)
    daemon = GuardDaemonServer(
        store,
        host="127.0.0.1",
        port=0,
    )
    # Register the actual installed-hook workspace before timing the readiness
    # barrier. The publisher is already started by HookWorker construction;
    # pre-registering prevents the measured first request from paying for a
    # second workspace-overlay publication and keeps the shared readiness budget
    # meaningful on slower Intel runners.
    register_workspace = getattr(daemon._server.hook_worker.policy_snapshot_publisher, "register_workspace", None)
    if callable(register_workspace):
        _ = register_workspace(workspace)
    reason_codes: dict[str, int] = {}
    route_receipts: list[dict[str, str]] = []
    routes = _ownership_routes()
    expected_routes = installed_route_identities(routes)
    expected = len(expected_routes)
    daemon.start()
    mode_invariants: dict[str, dict[str, object]] = {}
    worker_stats = evidence_stats = None
    readiness_budget_seconds = MAX_READINESS_P95_MS / 1_000.0
    try:
        readiness_started = time.monotonic()
        prepared_policy = daemon._server.hook_worker.prepare_workspace_policy(
            workspace,
            deadline=readiness_started + readiness_budget_seconds,
        )
        readiness_elapsed = time.monotonic() - readiness_started
        _require(
            prepared_policy is not None and readiness_elapsed <= readiness_budget_seconds,
            {
                "elapsed_ms": round(readiness_elapsed * 1_000, 2),
                "policy_ready": prepared_policy is not None,
            },
        )
        _exercise_installed_routes(daemon, guard_home, workspace, routes, route_receipts, reason_codes)
        verify_installed_route_identities(route_receipts, expected_routes)
        worker_stats = wait_for_route_corpus(
            daemon._server.hook_worker.metrics,
            expected=expected,
            timeout_seconds=45.0 if os.name == "nt" else 5.0,
        )
        writer = daemon._server.runtime_hook_evidence_writer
        # Count the route corpus receipts before the mode invariants send their
        # own PostToolUse requests, which write receipts of their own. A busy
        # store sends records through the writer's retry backoff on any
        # platform; the wait ends as soon as the corpus is durable.
        evidence_stats = wait_for_receipt_corpus(writer, expected=expected, timeout_seconds=45.0)
        mode_invariants = _exercise_mode_invariants(daemon, guard_home, workspace)
    finally:
        daemon.stop()
    if not isinstance(worker_stats, Mapping) or not isinstance(evidence_stats, Mapping):
        raise RuntimeError("native_default_auto_probe_failed: hook corpus stats missing")
    observed_routes_raw = worker_stats["routes"]
    if not isinstance(observed_routes_raw, dict):
        raise RuntimeError(f"native_default_auto_probe_failed: invalid route metrics: {worker_stats}")
    observed_routes = cast(dict[str, int], observed_routes_raw)
    _require(sum(observed_routes.values()) == expected, worker_stats)
    _require(observed_routes.get("native_resident") == expected, worker_stats)
    _require(receipt_corpus_is_complete(evidence_stats, expected=expected), evidence_stats)
    return {
        "routes": route_receipts,
        "route_count": expected,
        "native_resident_decisions": observed_routes.get("native_resident", 0),
        "native_oneshot_decisions": observed_routes.get("native_oneshot", 0),
        "python_semantic_decisions": observed_routes.get("python_semantic", 0),
        "fail_safe_decisions": observed_routes.get("native_fail_safe", 0),
        "reason_code_counts": reason_codes,
        "receipt_metrics": {
            "accepted": evidence_stats["receipt_accepted"],
            "processed": evidence_stats["receipt_processed"],
            "deduped": evidence_stats["receipt_deduped"],
            "dropped": evidence_stats["receipt_dropped"],
            "failures": evidence_stats["receipt_failures"],
            "durable_pending": evidence_stats["receipt_durable_pending"],
        },
        "mode_invariants": mode_invariants,
    }


def _require_clean_probe_environment() -> None:
    violations = proof_environment_violations()
    _require(not violations, {"unexpected_proof_environment": violations})
    for environment_name in (
        "HOL_GUARD_NATIVE",
        "HOL_GUARD_NATIVE_BINARY",
        "HOL_GUARD_HOOK_FAST_PATH",
        "HOL_GUARD_PYTHON_ORACLE",
        "HOL_GUARD_TEST_MODE",
        "HOL_GUARD_NATIVE_DIAGNOSTIC",
    ):
        _require(environment_name not in os.environ, f"{environment_name} must be unset")
    _require(native_mode() == "auto", f"unexpected native mode: {native_mode()}")
    os.environ["HOL_GUARD_NATIVE"] = "invalid"
    try:
        _require(native_mode() == "auto", "invalid native mode must resolve to auto")
    finally:
        os.environ.pop("HOL_GUARD_NATIVE", None)

    package_path = Path(codex_plugin_scanner.__file__).resolve()
    source_package = (_REPO_ROOT / "src" / "codex_plugin_scanner").resolve()
    _require(
        not package_path.is_relative_to(source_package),
        f"probe imported source tree package: {package_path}",
    )


def _probe_native_identity() -> tuple[NativeRuntimeStatus, NativeRuntimeIdentity, NativeRuntimeCapabilities]:
    status = native_runtime_status()
    _require(status.mode == "auto", status)
    _require(status.available and status.compatible, status)
    _require(status.reason == "native_ready", status)
    if status.identity is None or status.capabilities is None:
        raise RuntimeError(f"native_default_auto_probe_failed: {status}")
    return status, status.identity, status.capabilities


def _assert_binary_override_ignored(identity: NativeRuntimeIdentity) -> None:
    os.environ["HOL_GUARD_NATIVE_BINARY"] = "/definitely-missing/hol-guard-runtime"
    try:
        overridden = native_runtime_status()
        _require(overridden.mode == "auto", overridden)
        _require(overridden.available and overridden.compatible, overridden)
        _require(overridden.reason == "native_ready", overridden)
        _require(
            overridden.identity is not None and overridden.identity.path == identity.path,
            {"selected": overridden.identity, "expected": identity.path},
        )
    finally:
        os.environ.pop("HOL_GUARD_NATIVE_BINARY", None)


def _run_native_smoke(root: Path) -> NativeRuntimeHealthSnapshot:
    with native_policy_snapshot(root / "guard-home") as snapshot:
        clean = review_post_tool_native(
            _request(root, "const value = 1;\n", "default-auto-clean"),
            observe_mode=False,
            policy_snapshot=snapshot,
        )
        if clean is None:
            raise RuntimeError(
                f"native_default_auto_probe_failed: clean response missing: {native_resident_client_failure_code()}"
            )
        _require(clean.decision == "allow", clean)
        secret = review_post_tool_native(
            _request(root, _synthetic_github_token(), "default-auto-secret"),
            observe_mode=False,
            policy_snapshot=snapshot,
        )
        if secret is None:
            raise RuntimeError("native_default_auto_probe_failed: secret response missing")
        _require(secret.decision == "deny", secret)
        _require(secret.reason_code == "output_secret_match", secret)
        # Read health while the publisher still serves. Closing it cuts off a
        # policy check it may be making, which counts as a transport failure.
        return native_runtime_health(root / "guard-home")


def _run_temporary_probe(identity: NativeRuntimeIdentity) -> dict[str, object]:
    folder = tempfile.TemporaryDirectory(prefix="hg-auto-", dir=_short_temp_parent())
    with folder as temporary:
        root = Path(temporary)
        completed = False
        try:
            health = _run_native_smoke(root)
            _require(health.state == "healthy", health)
            _require(health.reason == "native_ready", health)
            _require(health.resident_failures == 0, health)
            _require(health.oneshot_failures == 0, health)
            _require(len(_native_state_files(root / "guard-home")) == 1, "native generation was not reused")
            corpus = _installed_hook_corpus(root)
            completed = True
            return corpus
        finally:
            cleanup_error: OSError | RuntimeError | None = None
            for guard_home in (root / "guard-home", root / "hook-home"):
                try:
                    _stop_native_runtime(identity.path, guard_home)
                except (OSError, RuntimeError) as exc:
                    message = f"native_default_auto_probe_cleanup_failed: {type(exc).__name__}"
                    print(message, file=sys.stderr)
                    cleanup_error = cleanup_error or exc
            if cleanup_error is not None and completed:
                raise cleanup_error
            if cleanup_error is None and completed:
                clean_up_released_folder(folder)


def _assert_legacy_native_modes_resolve_to_auto() -> None:
    for legacy in ("off", "shadow"):
        os.environ["HOL_GUARD_NATIVE"] = legacy
        try:
            _require(native_mode() == "auto", f"legacy native mode {legacy} must resolve to auto: {native_mode()}")
            resolved = native_runtime_status()
            _require(resolved.mode == "auto", resolved)
            _require(resolved.reason != "native_disabled", resolved)
        finally:
            os.environ.pop("HOL_GUARD_NATIVE", None)


def _build_probe_receipt(
    status: NativeRuntimeStatus,
    capabilities: NativeRuntimeCapabilities,
    installed_corpus: dict[str, object],
) -> dict[str, object]:
    return {
        "schema": "hol-guard.native-default-installed-receipt.v1",
        "corpus_scope": "normalized_daemon_ingress",
        "default_mode": "auto",
        "fast_path": "enabled",
        "runtime_reason": status.reason,
        "target": capabilities.target,
        "legacy_modes": "accepted_as_auto",
        "corpus_decisions": installed_corpus["route_count"],
        "resident_decisions": installed_corpus["route_count"],
        "resident_share": 1.0,
        "oneshot_decisions": 0,
        "fail_safe_decisions": installed_corpus["fail_safe_decisions"],
        "python_semantic_decisions": installed_corpus["python_semantic_decisions"],
        "route_receipts": installed_corpus["routes"],
        "reason_code_counts": installed_corpus["reason_code_counts"],
        "receipt_metrics": installed_corpus["receipt_metrics"],
        "mode_invariants": installed_corpus["mode_invariants"],
    }


def main(*, json_path: Path | None = None) -> int:
    _require_clean_probe_environment()
    package_path = Path(codex_plugin_scanner.__file__).resolve()
    source_package = (Path.cwd() / "src" / "codex_plugin_scanner").resolve()
    _require(
        not package_path.is_relative_to(source_package),
        f"probe imported source tree package: {package_path}",
    )

    status, identity, capabilities = _probe_native_identity()
    _assert_binary_override_ignored(identity)
    installed_corpus = _run_temporary_probe(identity)
    _assert_legacy_native_modes_resolve_to_auto()
    receipt = _build_probe_receipt(status, capabilities, installed_corpus)
    rendered = json.dumps(receipt, sort_keys=True)
    if json_path is not None:
        json_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", type=Path)
    arguments = parser.parse_args()
    raise SystemExit(main(json_path=arguments.json))
