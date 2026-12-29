"""One selected native client exchange and inspection-only phase classification."""

from __future__ import annotations

import json
import math
import os
import subprocess
import time
from collections.abc import Mapping
from typing import TYPE_CHECKING, TypeGuard

if TYPE_CHECKING:
    from .native_daemon_client import GuardDaemonRequestError


def is_string_object_dict(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, Mapping) and all(isinstance(key, str) for key in value)


def _inspection_runtime_path() -> tuple[str, bool]:
    from .native_daemon_client import _FEATURE, GuardDaemonTransportError
    from .native_runtime import native_runtime_status

    try:
        status = native_runtime_status(deadline_monotonic=time.monotonic() + 10.0)
    except RuntimeError as error:
        raise GuardDaemonTransportError("Guard daemon client needs the native runtime") from error
    if (
        not status.available
        or not status.compatible
        or status.identity is None
        or status.capabilities is None
        or _FEATURE not in status.capabilities.features
    ):
        raise GuardDaemonTransportError("Guard daemon client needs the native runtime")
    return str(status.identity.path), "command-inspection-phase-v1" in status.capabilities.features


class _InspectionReplyError(ValueError):
    """The selected current native reply had ambiguous JSON."""


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for name, value in pairs:
        if name in result:
            raise _InspectionReplyError("duplicate inspection reply field")
        result[name] = value
    return result


def _reject_constant(_name: str) -> object:
    raise _InspectionReplyError("nonfinite inspection reply number")


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise _InspectionReplyError("nonfinite inspection reply number")
    return result


def _inspection_result_unavailable() -> GuardDaemonRequestError:
    from .native_daemon_client import GuardDaemonRequestError

    return GuardDaemonRequestError("Guard inspection result is unavailable", code="inspection_result_unavailable")


def _valid_inspection_reply(body: dict[str, object], command: object) -> bool:
    # The selected current native client validates the full response. Recheck
    # the discriminator and readiness before this process can retry or render.
    status, floor = body.get("status"), body.get("minimum_action")
    if (
        type(body.get("schema_version")) is not int
        or body.get("schema_version") != 2
        or not isinstance(command, str)
        or body.get("command") != command.strip()
        or not isinstance(status, str)
        or status not in {"review", "no_match", "native_unavailable"}
        or not isinstance(floor, str)
        or floor not in {"allow", "monitor", "review", "block"}
        or body.get("policy_evaluation") != "not_run"
        or body.get("side_effects") != "none"
    ):
        return False
    classification = body.get("classification")
    if not is_string_object_dict(classification):
        return False
    wrappers = classification.get("wrapper_chain")
    action = classification.get("action_class")
    controlling_rule = body.get("controlling_rule_id")
    model = body.get("command_model")
    if (
        classification.get("matched") is not (status == "review")
        or type(classification.get("explicitly_benign")) is not bool
        or (status == "native_unavailable" and classification.get("explicitly_benign") is not False)
        or "action_class" not in classification
        or (action is not None and not isinstance(action, str))
        or not isinstance(classification.get("reason"), str)
        or not isinstance(classification.get("normalized_command"), str)
        or not isinstance(wrappers, list)
        or not all(isinstance(item, str) for item in wrappers)
        or not all(
            isinstance(body.get(name), list) for name in ("risk_classes", "signals", "extensions", "rules", "trace")
        )
        or "controlling_rule_id" not in body
        or (controlling_rule is not None and not isinstance(controlling_rule, str))
        or "command_model" not in body
        or (not is_string_object_dict(model) and not (status == "native_unavailable" and model is None))
    ):
        return False
    if status != "native_unavailable":
        return True
    readiness = body.get("readiness")
    if not is_string_object_dict(readiness):
        return False
    commands = readiness.get("recovery_commands")
    reason = readiness.get("reason_code")
    if (
        readiness.get("verdict") != "not_evaluated"
        or readiness.get("safe_verdict") is not False
        or not isinstance(commands, list)
        or not commands
        or not all(isinstance(command, str) for command in commands)
        or not isinstance(reason, str)
    ):
        return False
    if readiness.get("state") == "unavailable" and floor == "review":
        return reason in {
            "native_review_unavailable",
            "daemon_not_running",
            "daemon_start_failed",
            "daemon_start_timeout",
            "daemon_request_failed",
        }
    return (
        readiness.get("state") == "failed"
        and floor == "block"
        and reason
        in {
            "native_evaluation_failed",
            "inspection_terminal_rejected",
            "inspection_result_unavailable",
        }
    )


def _run_phase_aware_inspection(argv: list[str], data: bytes, timeout: float) -> subprocess.CompletedProcess[bytes]:
    """Separate a failed creation from an exchange that may have reached the daemon."""
    from .native_daemon_client import GuardDaemonTransportError

    try:
        process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as error:
        # No daemon-client executable started. The old repair/retry is safe.
        raise GuardDaemonTransportError("Guard daemon request failed") from error
    # Match subprocess.run's cleanup: kill and drain on Windows timeout,
    # wait on POSIX timeout, and always reap on any other exceptional exit.
    with process:
        try:
            stdout, stderr = process.communicate(data, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            process.kill()
            if os.name == "nt":
                error.stdout, error.stderr = process.communicate()
            else:
                process.wait()
            raise
        except BaseException:
            process.kill()
            raise
        return subprocess.CompletedProcess(argv, process.wait(), stdout, stderr)


def exchange(daemon_url: str, auth: str, op: str, timeout: float, **fields: object) -> dict[str, object]:
    # The existing public exception types and mockable selected-runtime seam
    # remain in native_daemon_client; this module only owns the exchange.
    from .native_daemon_client import (
        _PROCESS_MARGIN_S,
        _SCHEMA,
        GuardDaemonTimeoutError,
        GuardDaemonTransportError,
        _runtime_path,
    )

    if not math.isfinite(timeout) or timeout <= 0.0:
        raise GuardDaemonTimeoutError("Guard daemon request timed out")
    request: dict[str, object] = {
        "schema": _SCHEMA,
        "op": op,
        "daemon_url": daemon_url,
        "auth": auth,
        "timeout_ms": max(1, math.ceil(timeout * 1000)),
    }
    request.update({key: value for key, value in fields.items() if value is not None})
    inspection = (
        op == "request" and fields.get("method") == "POST" and fields.get("path") == "/v1/extension-controls/inspect"
    )
    phase_aware = False
    try:
        runtime, phase_aware = _inspection_runtime_path() if inspection else (_runtime_path(), False)
        argv = [runtime, "daemon-client", "--stdin"]
        data = json.dumps(request).encode("utf-8")
        if phase_aware:
            completed = _run_phase_aware_inspection(argv, data, timeout + _PROCESS_MARGIN_S)
        else:
            completed = subprocess.run(
                argv, input=data, capture_output=True, timeout=timeout + _PROCESS_MARGIN_S, check=False
            )
    except subprocess.TimeoutExpired as error:
        if phase_aware:
            raise _inspection_result_unavailable() from error
        raise GuardDaemonTimeoutError("Guard daemon request timed out") from error
    except OSError as error:
        if phase_aware:
            raise _inspection_result_unavailable() from error
        raise GuardDaemonTransportError("Guard daemon request failed") from error
    if phase_aware and completed.returncode != 0:
        raise _inspection_result_unavailable()
    try:
        reply = (
            json.loads(
                completed.stdout,
                object_pairs_hook=_unique_pairs,
                parse_constant=_reject_constant,
                parse_float=_finite_float,
            )
            if phase_aware
            else json.loads(completed.stdout)
        )
    except (json.JSONDecodeError, UnicodeDecodeError, _InspectionReplyError) as error:
        if phase_aware:
            raise _inspection_result_unavailable() from error
        raise GuardDaemonTransportError("Guard daemon client sent an invalid reply") from error
    except (RecursionError, ValueError) as error:
        if phase_aware:
            raise _inspection_result_unavailable() from error
        raise
    if not is_string_object_dict(reply):
        if phase_aware:
            raise _inspection_result_unavailable()
        raise GuardDaemonTransportError("Guard daemon client sent an invalid reply")
    if phase_aware:
        kind = reply.get("error")
        body = reply.get("ok")
        request_body = fields.get("body")
        command = request_body.get("command") if is_string_object_dict(request_body) else None
        if kind is None and is_string_object_dict(body) and _valid_inspection_reply(body, command):
            return reply
        if (
            kind == "http"
            and type(reply.get("status")) is int
            and isinstance(reply.get("message"), str)
            and "ok" not in reply
        ):
            code, action = reply.get("code"), reply.get("recovery_action")
            status = reply.get("status")
            if action is None and (
                (status == 401 and code == "unauthorized")
                or (status == 403 and code == "forbidden_origin")
                or (status == 503 and code in (None, "inspection_pre_dispatch_unavailable"))
                or (status == 400 and code in ("invalid_cwd", "invalid_home_dir", "invalid_inspection_command"))
                or (
                    status == 502
                    and isinstance(code, str)
                    and code in {"inspection_terminal_rejected", "inspection_result_unavailable"}
                )
            ):
                return reply
        if (
            isinstance(kind, str)
            and kind in {"transport", "timeout", "schema"}
            and reply.get("status") is None
            and isinstance(reply.get("message"), str)
            and "ok" not in reply
        ):
            return reply
        raise _inspection_result_unavailable()
    return reply
