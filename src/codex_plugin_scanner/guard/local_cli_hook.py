"""Forward one CLI observation and pass its reply to the native grant verifier."""

from __future__ import annotations

import os
import sqlite3
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4

from . import store_storage_gate
from .models import GuardAction
from .native_context import _canonical_request_sha256, ensure_resident_prerequisite
from .native_execution import _resident_request
from .native_guard_store import _raise_for_code
from .native_hook_availability import offline_availability
from .native_resident_wire import _matches_variant
from .native_runtime import native_runtime_status
from .sqlite_tuning import sqlite_connect_timeout_seconds, sqlite_operation_deadline_monotonic

if TYPE_CHECKING:
    from .store import GuardStore

_WIRE = offline_availability()["resident_transport"]["local_cli"]
LOCAL_CLI_HOOK_FEATURE: str = _WIRE["feature"]
_RESULT_SCHEMA: str = _WIRE["result"]
_TIMEOUT_SECONDS = 10.0
# The request carries the caller environment, as the identity call it replaces did.
_MAX_REQUEST_BYTES = 2 * 1024 * 1024
ALLOW_CONTAINED_WITH_GRANT: str = _WIRE["contained"]


class GrantVerificationError(RuntimeError):
    """The resident answered but the launcher could not authenticate the reply."""


@dataclass(frozen=True, slots=True)
class ContainedGrant:
    """The allowed grant a sandbox-bound command runs widened by."""

    cli_id: str
    identity_hash: str
    name: str
    capabilities: tuple[str, ...]

    def prepare_input(self) -> dict[str, object]:
        """The ``grant`` field of ``prepare_workspace_contained``."""
        return {"identity_hash": self.identity_hash, "name": self.name, "capabilities": list(self.capabilities)}


def local_cli_contained_grant(
    store: GuardStore,
    *,
    command: str,
    cwd: Path,
    home_dir: Path | None,
    current_action: GuardAction,
    reason_code: str | None,
    grant_allowed: bool = True,
    path: str | None = None,
) -> tuple[str, ContainedGrant | None, Mapping[str, str] | None] | None:
    """Ask the resident about the CLI ``command`` launches.

    ``path`` is the ``PATH`` the agent runs the command with. A daemon started by
    the OS has its own short ``PATH``, so without it a CLI the agent finds in
    ``~/.local/bin`` would resolve to nothing here and miss its grant.
    """

    # A caller operation clock bounds the call, as it bounds a store call.
    operation_deadline = sqlite_operation_deadline_monotonic()
    timeout_seconds = _TIMEOUT_SECONDS
    if operation_deadline is not None:
        timeout_seconds = min(timeout_seconds, operation_deadline - time.monotonic())
        if timeout_seconds <= 0:
            raise TimeoutError("Guard storage operation deadline expired.")
    request: dict[str, object] = {
        "schema": _WIRE["request"],
        "request_id": f"local-cli-hook-{uuid4().hex}",
        "store_path": str(store.path),
        "guard_home": str(store.guard_home),
        "source": store.guard_source,
        "busy_timeout_ms": max(1, int(sqlite_connect_timeout_seconds() * 1000)),
        "command": command,
        "cwd": str(cwd),
        "home_dir": None if home_dir is None else str(home_dir),
        "user_home": str(Path.home()),
        "env": launch_env(path),
        "current_action": current_action,
        "grant_allowed": grant_allowed,
    }
    # Rust leaves an absent reason out of the digest material.
    if reason_code is not None:
        request["current_reason_code"] = reason_code
    digest = "sha256:" + _canonical_request_sha256(request)
    if not ensure_resident_prerequisite(store.guard_home):
        return None
    status = native_runtime_status()
    inline = status.capabilities is not None and "local-cli-hook-client-settlement-v1" in status.capabilities.features
    with store_storage_gate.hold_storage_gate(store.guard_home, exclusive=False):
        response = _resident_request(
            operation="local_cli_hook_checked" if inline else "local_cli_hook",
            status=status,
            request=request,
            guard_home=store.guard_home,
            timeout_seconds=timeout_seconds,
            required_feature=LOCAL_CLI_HOOK_FEATURE,
            response_schema=_RESULT_SCHEMA,
            max_request_bytes=_MAX_REQUEST_BYTES,
        )
    # The resident may have written the store, as a store call would.
    store._repair_store_permissions()
    if response is None:
        return None
    from .mdm.runtime_request import runtime_answer

    deadline = time.monotonic() + 2.0
    if operation_deadline is not None:
        deadline = min(deadline, operation_deadline)
    verdict = response.pop("client_settlement", None) if inline else None
    if verdict is not None and (
        response.get("request_id") != request["request_id"] or response.get("request_sha256") != digest
    ):
        raise GrantVerificationError
    if verdict is None:
        # An older client still uses the standalone verifier. It receives
        # only the returned document and its binding, never another launch.
        try:
            verdict = runtime_answer(
                _WIRE["reply_feature"],
                _WIRE["plan_command"],
                {
                    "operation": "settle",
                    "request_id": request["request_id"],
                    "request_sha256": digest,
                    "current_action": current_action,
                    "current_reason_code": reason_code,
                    "grant_allowed": grant_allowed,
                    "reply": response,
                },
                output_limit=64 * 1024,
                deadline=deadline,
                bounded_input=True,
                allow_bundled_helper=True,
            )
        except (OSError, RuntimeError, ValueError, TypeError) as error:
            raise GrantVerificationError from error
    # A lost verifier reply may conceal a block. Never repeat the observation.
    if not isinstance(verdict, dict) or time.monotonic() >= deadline:
        raise GrantVerificationError
    if _matches_variant(verdict, {"unbound": True}):
        return None
    if set(verdict) == {"store_error"} and isinstance(verdict["store_error"], str):
        _raise_store_failure(store, verdict["store_error"])
    spec = _WIRE["settlement"]
    payload = response.get("payload")
    action = verdict.get("action")
    if not isinstance(payload, dict) or not isinstance(action, str):
        raise GrantVerificationError
    if _matches_variant(verdict, spec["plain"]):
        if not _matches_variant(payload, {"action": [action]}, optional=spec["plain_optional"]):
            raise GrantVerificationError
        if action not in spec["plain_actions"].get(current_action, ()):
            raise GrantVerificationError
        return action, None, None
    if not _matches_variant(verdict, spec["widened"]):
        raise GrantVerificationError
    # Compare every field of the verified answer with the original resident payload.
    if payload != {wire: verdict[key] for key, wire in spec["bindings"].items()}:
        raise GrantVerificationError
    fields, route = verdict["grant"], verdict["route"]
    if not isinstance(fields, dict) or not isinstance(route, dict):
        raise GrantVerificationError
    grant = ContainedGrant(fields["cli_id"], fields["identity_hash"], fields["name"], tuple(fields["capabilities"]))
    return action, grant, route


def launch_env(path: str | None) -> dict[str, str]:
    """This process's environment with the agent's ``PATH``, as the resident resolves a launch."""

    env = dict(os.environ)
    if path is not None:
        env["PATH"] = path
    return env


def _raise_store_failure(store: GuardStore, code: str) -> None:
    """Raise the store failure as a store call would, recovering the store first."""

    try:
        _raise_for_code(code, None)
    except sqlite3.DatabaseError as failure:
        # The step already ran against the failed store: recover it for the
        # next call, then surface this failure.
        try:
            store._recover_fatal_sqlite_store(failure)
        except Exception as recovery_error:
            raise recovery_error from failure
        raise
