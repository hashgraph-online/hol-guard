"""Resident projection of the committed hook review binding."""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypeVar

from .native_execution import _resident_request
from .native_hook_availability import offline_availability
from .native_payload_facts import project_fact_inputs
from .native_runtime import native_runtime_status
from .native_runtime_resilience import native_record_resident_failure, native_record_resident_success

_TRANSPORT = offline_availability()["resident_transport"]
_BINDING = _TRANSPORT["binding"]


def native_hook_review_binding(
    marker: Mapping[str, object],
    business_identity: bytes,
    cli_revision: object,
    guard_home: Path,
    *,
    deadline: float | None = None,
) -> str | None:
    """Validate and project one committed binding through the resident."""

    if cli_revision is not None and type(cli_revision) is not int:
        return None
    status = native_runtime_status(deadline_monotonic=deadline)
    if status.identity is None:
        return None
    timeout_seconds = _BINDING["timeout_ms"] / 1000
    if deadline is not None:
        timeout_seconds = min(timeout_seconds, deadline - time.monotonic())
    if timeout_seconds <= 0:
        return None
    snapshot = dict(marker)
    request: dict[str, object] = {
        "schema": _BINDING["schema"],
        "request_id": f"hook-review-binding-{uuid.uuid4().hex}",
        "marker": snapshot,
        "business_identity_hex": business_identity.hex(),
        "cli_revision": cli_revision,
    }
    try:
        expected = [snapshot.get(key) for key in _BINDING["marker"]]
        expected.extend(request[key] for key in _BINDING["suffix"])
        # Freeze the request before transport. Comparing JSON keeps boolean
        # stamps distinct from integers both here and across the review.
        binding = json.dumps(expected, sort_keys=True, allow_nan=False)
        response = _resident_request(
            operation="hook_review_binding",
            request=request,
            guard_home=guard_home,
            timeout_seconds=timeout_seconds,
            required_feature=_BINDING["feature"],
            response_schema=_TRANSPORT["schemas"]["hook_review_binding"],
            record_success=False,
            status=status,
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return None
    if response is None:
        return None
    result = response.get("result") if isinstance(response, Mapping) else None
    token = result.get("token") if isinstance(result, Mapping) else None
    try:
        matches = isinstance(token, list) and json.dumps(token, sort_keys=True, allow_nan=False) == binding
    except (ValueError, TypeError, RecursionError):
        matches = False
    if (
        not isinstance(result, Mapping)
        or set(result) != {"request_id", "token"}
        or result.get("request_id") != request["request_id"]
        or not matches
    ):
        native_record_resident_failure(status.identity.sha256, guard_home, reason="native_hook_review_binding_result")
        return None
    native_record_resident_success(status.identity.sha256, guard_home)
    return binding


__all__ = ["native_hook_review_binding"]


def native_review_settle_claimed_payload(
    store: object,
    *,
    request: Mapping[str, Any],
    payload: Mapping[str, object],
    workspace: Path | None,
    identity: str,
    claimed_approval_request_id: str | None,
) -> object:
    """Attach the host-local payload and grant to the worker's final store operation."""
    settle = getattr(store, "submit_claimed_review", None)
    if not callable(settle):
        return None
    args = request["args"]
    try:
        return settle(
            request["method"],
            **args,
            payload=project_fact_inputs(payload, harness=args["harness"]),
            workspace=str(workspace) if workspace is not None else None,
            identity=identity,
            claimed_saved_allow_hash=identity,
            claimed_approval_request_id=claimed_approval_request_id,
            now=datetime.now(tz=timezone.utc).isoformat(),
        )
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        return None


def relay_launch(
    workspace: Path | None, home_dir: Path | None, *, claim: bool, claimed: bool = False
) -> dict[str, object] | None:
    from .hook_review.hook_fail_closed import PAUSE_DELIVERY
    from .native_hook_availability import projected_route

    facts = {"home": home_dir is not None, "claim": claim, "claimed": claimed}
    if projected_route(PAUSE_DELIVERY["admission"]["relay"], facts, {}) != "launch":
        return None
    return {"workspace": workspace and str(workspace), "home_dir": str(home_dir)}


def admitted_call_payload(payload: Mapping[str, object]) -> dict[str, object]:
    from .hook_review.hook_fail_closed import PAUSE_DELIVERY

    return {key: payload[key] for key in PAUSE_DELIVERY["admission"]["witness"] if key in payload}


def admission_channels(store: object) -> dict[str, bool]:
    return {
        "direct": callable(getattr(store, "record_native_review_admission", None)),
        "legacy": callable(getattr(store, "record_native_admitted_call", None)),
    }


class AdmissionWriter:
    """Keep witness data local and expose one store operation per callback."""

    def __init__(
        self,
        store: object,
        harness: str,
        payload: Mapping[str, object],
        status: object,
        relay_launch: Mapping[str, object] | None,
    ) -> None:
        self.bridge = getattr(store, "native_review_pause_effect", None)
        self.direct = getattr(store, "record_native_review_admission", None)
        self.legacy = getattr(store, "record_native_admitted_call", None)
        self.witness = {
            "harness": harness,
            "payload": admitted_call_payload(payload),
            "now": datetime.now(tz=timezone.utc).isoformat(),
        }
        self.args = {**self.witness, "approval_reuse_status": status}
        if relay_launch is not None:
            self.args["relay_call"] = {**relay_launch, "payload": dict(payload)}

    def record(self, route: str, action: str | None) -> bool:
        """Report only a definitive unsupported operation."""
        try:
            if route == "pause" and callable(self.bridge):
                self.bridge(action=action, method="record_native_review_admission", args=self.args)
            elif route == "direct" and callable(self.direct):
                self.direct(**self.args)
            elif route == "legacy" and callable(self.legacy):
                self.legacy(**self.witness)
        except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error) as error:
            return getattr(error, "reason", None) == "native_guard_store_method_unknown"
        return False


_Response = TypeVar("_Response", bound=Mapping[str, object] | None)


def admit_accepted_call(
    store: object,
    *,
    harness: str,
    payload: Mapping[str, object],
    response: _Response,
    relay_launch: Mapping[str, object] | None = None,
    routes: tuple[str, ...],
    pause_action: str | None = None,
) -> _Response:
    """Execute only the supplied store operations after the final binding check."""
    from .native_hook_direct import _DRIVER
    from .native_stdio import driver_exchange

    if not routes or response is None:
        return response
    status = response.get("approval_reuse_status")
    writer = AdmissionWriter(store, harness, payload, status, relay_launch)

    def record(step: dict[str, Any]) -> dict[str, object]:
        if step["op"] != "record" or step["route"] not in routes:
            return {"ok": False}
        return {"ok": True, "unknown": writer.record(step["route"], pause_action)}

    # The answer is settled. Never replay a lost exchange or revoke the
    # decision if the witness writer is unavailable.
    driver_exchange(
        _DRIVER,
        time.monotonic() + offline_availability()["cli_worker"]["delivery_seconds"],
        {"witness": {"status": status, "routes": routes}},
        record,
    )
    return response


__all__ += [
    "admit_accepted_call",
    "native_review_settle_claimed_payload",
]
