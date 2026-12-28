"""Unlisted CLI observation and grants: one resident call records and decides, Python presents."""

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
from .native_hook_availability import offline_availability, projected_route
from .sqlite_tuning import sqlite_connect_timeout_seconds, sqlite_operation_deadline_monotonic

if TYPE_CHECKING:
    from .store import GuardStore

_WIRE = offline_availability()["resident_transport"]["local_cli"]
LOCAL_CLI_HOOK_FEATURE: str = _WIRE["feature"]
_RESULT_SCHEMA: str = _WIRE["result"]
_STORE_CODE_PREFIX = "native_guard_store_"
_TIMEOUT_SECONDS = 10.0
# The request carries the caller environment, as the identity call it replaces did.
_MAX_REQUEST_BYTES = 2 * 1024 * 1024
ALLOW_CONTAINED_WITH_GRANT: str = _WIRE["contained"]
_PAYLOAD_FIELDS = frozenset(_WIRE["payload_fields"])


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
    with store_storage_gate.hold_storage_gate(store.guard_home, exclusive=False):
        response = _resident_request(
            operation="local_cli_hook",
            request=request,
            guard_home=store.guard_home,
            timeout_seconds=timeout_seconds,
            required_feature=LOCAL_CLI_HOOK_FEATURE,
            response_schema=_RESULT_SCHEMA,
            max_request_bytes=_MAX_REQUEST_BYTES,
        )
    # The resident may have written the store, as a store call would.
    store._repair_store_permissions()
    if (
        response is None
        or response.get("schema") != _RESULT_SCHEMA
        or response.get("request_id") != request["request_id"]
        or response.get("request_sha256") != digest
    ):
        return None
    status, code, payload = response.get("status"), response.get("code"), response.get("payload")
    if status == "error" and isinstance(code, str) and code.startswith(_STORE_CODE_PREFIX):
        _raise_store_failure(store, code)
    if status != "ok" or code != "ok" or not isinstance(payload, dict):
        return None
    if "action" not in payload or not set(payload) <= _PAYLOAD_FIELDS:
        return None
    action = payload["action"]
    if not isinstance(action, str):
        return None
    if action == ALLOW_CONTAINED_WITH_GRANT:
        from .mdm.runtime_request import runtime_answer

        deadline = time.monotonic() + 2.0
        verdict = runtime_answer(
            _WIRE["plan_feature"],
            _WIRE["plan_command"],
            {
                "operation": "widening",
                "current_action": current_action,
                "current_reason_code": reason_code,
                "grant_allowed": grant_allowed,
                "payload": payload,
            },
            output_limit=4096,
            deadline=deadline if operation_deadline is None else min(deadline, operation_deadline),
            bounded_input=True,
            allow_bundled_helper=True,
        )
        if verdict is None or verdict.get("accepted") is not True:
            return None
        fields = payload["contained_grant"]
        grant = ContainedGrant(fields["cli_id"], fields["identity_hash"], fields["name"], tuple(fields["capabilities"]))
        return action, grant, payload["contained_route"]
    # Only a grant can change the action, and only to allow, block or review.
    if (
        "contained_grant" in payload
        or "contained_route" in payload
        or projected_route(_WIRE["plain"], payload, {"$unchanged": action == current_action}) != "accept"
    ):
        return None
    return action, None, None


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
