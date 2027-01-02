"""Read-only local policy status; Rust owns the report and terminal output."""

from __future__ import annotations

import urllib.error
import urllib.parse
from collections.abc import Mapping
from typing import Final, cast

from .native_context import _native_runtime_status_memo
from .native_policy_display import NativePolicyDisplayError, display_available, project_display
from .policy_decision_explain import ACTIVE_POLICY_ERRORS, active_policy_document
from .policy_document import policy_document_digest
from .store import GuardStore
from .synced_policy import synced_policy_bundle_validation

DELIVERY_PATH: Final = "/api/guard/policy/delivery"
FEATURE: Final = "native-policy-passive-display-v1"
_MAX_DEVICES = 500


class PolicyStatusUnavailableError(RuntimeError):
    """The selected native runtime could not return the passive report."""


def normalized_policy_delivery_url(sync_url: str) -> str:
    """Map the receipts sync URL onto the Cloud policy delivery route on the same host."""

    parsed = urllib.parse.urlsplit(sync_url)
    prefix = parsed.path.rstrip("/")
    for suffix in ("/registry/api/v1/guard/receipts/sync", "/api/guard/receipts/sync"):
        if prefix == suffix:
            path = suffix.replace("/receipts/sync", "/policy/delivery")
            return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, ""))
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, DELIVERY_PATH, parsed.query, ""))


def _local_policy(store: GuardStore) -> dict[str, object] | None:
    """The policy installed on this device (imported file or synced rules), apart from Cloud bundle metadata."""

    try:
        document = active_policy_document(store)
    except ACTIVE_POLICY_ERRORS:
        return None
    if not document.rules:
        return None
    return {
        "documentId": document.metadata.id,
        "digest": policy_document_digest(document),
        "rules": len(document.rules),
    }


def _object(value: object) -> Mapping[str, object]:
    return cast(Mapping[str, object], value) if isinstance(value, dict) else {}


def _select(value: object, *keys: str) -> dict[str, object]:
    row = _object(value)
    return {key: row.get(key) for key in keys}


def _local_facts(store: GuardStore) -> dict[str, object]:
    rows = store.policy_bundle_trust_rows()
    validated, rejection = synced_policy_bundle_validation(store, rows=rows)
    defaults = _object(validated).get("policyDefaults")
    return {
        "document": _local_policy(store),
        "bundle": _select(rows.policy_bundle, "bundleVersion", "bundleHash", "rolloutState"),
        "ack": _select(rows.policy_bundle_ack, "bundleVersion", "status", "appliedAt", "observedAt"),
        "stored_error": _select(rows.policy_bundle_last_error, "reason", "ruleId", "message"),
        "mode": _object(defaults).get("mode"),
        "last_sync": _object(rows.sync_summary).get("synced_at"),
        "rejection": rejection,
        "enforced": validated is not None,
    }


def _read_delivery(store: GuardStore) -> dict[str, object]:
    """Read ``/api/guard/policy/delivery``; return ``{"available": False, "reason": ...}`` on any failure."""

    from .runtime import cloud_bundle_sync
    from .runtime.runner import (
        GuardSyncAuthorizationExpiredError,
        GuardSyncNotConfiguredError,
        _resolve_guard_sync_auth_context,
    )

    try:
        auth_context = _resolve_guard_sync_auth_context(store)
        request_url = normalized_policy_delivery_url(str(auth_context["sync_url"]))
        response = cloud_bundle_sync.cloud_json_request(
            auth_context, url=request_url, body=None, timeout_seconds=15, retry_timeout_seconds=20
        )
    except (GuardSyncNotConfiguredError, GuardSyncAuthorizationExpiredError):
        return {"reason": "not_signed_in"}
    except urllib.error.HTTPError as error:
        return {"reason": "not_supported" if error.code == 404 else f"http_{error.code}"}
    except (OSError, ValueError, KeyError):
        return {"reason": "unreachable"}
    except RuntimeError:
        # A non-object response, a rate-limited refresh or an unavailable sync: status still prints.
        return {"reason": "unavailable"}
    if not isinstance(response, dict):
        return {"reason": "invalid_response"}
    metadata = _object(store.get_device_metadata())
    cloud = _select(response, "versionNumber", "deviceCount", "inactiveDeviceCount")
    cloud["stateCounts"] = _select(response.get("stateCounts"), "applied", "pending", "rejected")
    devices = response.get("devices")
    cloud["devices"] = (
        [_select(item, "id", "name", "state", "reason") for item in devices[:_MAX_DEVICES] if isinstance(item, dict)]
        if isinstance(devices, list)
        else []
    )
    return {"response": cloud, "installation_id": metadata.get("installation_id")}


def _frame_caption(value: object, limit: int, *, number: bool = False) -> object:
    if isinstance(value, int) and not isinstance(value, bool) and number:
        return value
    if not isinstance(value, str):
        return None
    if len(value) <= limit:
        return value
    trimmed = value.strip()
    if len(trimmed) <= limit:
        return trimmed
    # A trailing nonspace keeps Rust's trimming from removing space that is
    # inside the original visible prefix. It is beyond the rendered limit.
    return trimmed[:limit] + "."


def _frame_captions(values: object, lengths: dict[str, int]) -> dict[str, object]:
    row = _object(values)
    return {key: _frame_caption(row.get(key), length, number=key == "bundleVersion") for key, length in lengths.items()}


def _count_field(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _frame_local(local: dict[str, object]) -> dict[str, object]:
    return {
        **local,
        "bundle": _frame_captions(local["bundle"], {"bundleVersion": 200, "bundleHash": 200, "rolloutState": 200}),
        "ack": _frame_captions(
            local["ack"], {"bundleVersion": 200, "status": 200, "appliedAt": 200, "observedAt": 200}
        ),
        "stored_error": _frame_captions(local["stored_error"], {"reason": 200, "ruleId": 128, "message": 512}),
        "mode": _frame_caption(local["mode"], 200),
        "last_sync": _frame_caption(local["last_sync"], 200),
    }


def _frame_delivery(facts: dict[str, object]) -> dict[str, object]:
    response = facts.get("response")
    if not isinstance(response, dict):
        return facts
    devices = response.get("devices")
    counts = _object(response.get("stateCounts"))
    installation_id = facts.get("installation_id")
    # Invalid or oversized local IDs cannot equal a projected device ID.
    # Keep null (matching a null device ID in the old report) distinct.
    if installation_id is not None and (not isinstance(installation_id, str) or len(installation_id) > 128):
        installation_id = False
    return {
        "installation_id": installation_id,
        "response": {
            **{key: _count_field(response.get(key)) for key in ("versionNumber", "inactiveDeviceCount", "deviceCount")},
            "stateCounts": {key: _count_field(counts.get(key)) for key in ("applied", "pending", "rejected")},
            "devices": [_frame_captions(item, {"id": 128, "name": 128, "state": 32, "reason": 200}) for item in devices]
            if isinstance(devices, list)
            else [],
        },
    }


def _project_status_display(operation: str, facts: dict[str, object]) -> dict[str, object]:
    try:
        return project_display(operation, facts)
    except NativePolicyDisplayError as error:
        raise PolicyStatusUnavailableError from error


def local_policy_status(store: GuardStore) -> dict[str, object]:
    if not display_available():
        raise PolicyStatusUnavailableError
    return _project_status_display("local", _frame_local(_local_facts(store)))


def fetch_policy_delivery(store: GuardStore) -> dict[str, object]:
    if not display_available():
        raise PolicyStatusUnavailableError
    return _project_status_display("delivery", _frame_delivery(_read_delivery(store)))


def policy_status_payload(store: GuardStore, *, offline: bool) -> dict[str, object]:
    payload = local_policy_status(store)
    payload["delivery"] = {"available": False, "reason": "offline"} if offline else fetch_policy_delivery(store)
    return payload


def format_policy_status(payload: dict[str, object]) -> str:
    answer = _project_status_display("render", payload)
    if set(answer) != {"text"} or not isinstance(answer["text"], str):
        raise PolicyStatusUnavailableError
    return answer["text"]


def policy_status_report(store: GuardStore, *, offline: bool) -> tuple[dict[str, object], str]:
    status = _native_runtime_status_memo()
    if not status.compatible or status.capabilities is None or not display_available():
        # The local store must remain the selected native owner. The pure
        # report command has no state or Cloud access of its own.
        raise PolicyStatusUnavailableError
    local = _local_facts(store)
    delivery: dict[str, object] = {"reason": "offline"} if offline else _read_delivery(store)
    try:
        answer = project_display("report", {"local": _frame_local(local), "delivery": _frame_delivery(delivery)})
        payload, text = answer.get("payload"), answer.get("text")
        if (
            isinstance(payload, dict)
            and {"local", "live", "lastSync", "lastAck", "rejectionReason", "delivery"} <= payload.keys()
            and isinstance(text, str)
        ):
            return cast(dict[str, object], payload), text
    except NativePolicyDisplayError as error:
        raise PolicyStatusUnavailableError from error
    raise PolicyStatusUnavailableError
