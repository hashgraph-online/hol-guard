"""Proxy Cloud exception request creation to Guard Cloud."""

from __future__ import annotations

import json
import logging
import urllib.error

from .native_runner_authority import NativeRunnerAuthorityError
from .runtime.runner_native_sync import sync_url as derived_sync_url
from .store import GuardStore

_LOGGER = logging.getLogger(__name__)

_VALID_SCOPES = frozenset({"artifact", "publisher", "harness", "workspace"})


class CloudExceptionRequestError(RuntimeError):
    status: int

    def __init__(self, message: str, *, status: int = 502) -> None:
        super().__init__(message)
        self.status = status


def normalized_cloud_exception_requests_url(sync_url: str) -> str:
    try:
        return derived_sync_url("exception_requests", sync_url)
    except NativeRunnerAuthorityError as error:
        raise CloudExceptionRequestError(
            "Guard could not reach its local runtime to route the exception request.", status=502
        ) from error


def _as_trimmed_string(value: object | None) -> str | None:
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    return trimmed if trimmed else None


def _scope_selector_present(payload: dict[str, object]) -> bool:
    scope = payload.get("scope")
    if scope == "artifact":
        return isinstance(payload.get("artifactId"), str) and bool(str(payload.get("artifactId")).strip())
    if scope == "publisher":
        return isinstance(payload.get("publisher"), str) and bool(str(payload.get("publisher")).strip())
    if scope == "harness":
        return isinstance(payload.get("harness"), str) and bool(str(payload.get("harness")).strip())
    if scope == "workspace":
        workspace_id = _as_trimmed_string(payload.get("workspaceId"))
        working_directory = _as_trimmed_string(payload.get("workingDirectory"))
        return workspace_id is not None or working_directory is not None
    return False


def validate_cloud_exception_request_payload(payload: dict[str, object]) -> dict[str, object]:
    scope = _as_trimmed_string(payload.get("scope"))
    if scope not in _VALID_SCOPES:
        raise ValueError("Guard exception request scope is invalid.")
    requested_by = _as_trimmed_string(payload.get("requestedBy"))
    reason = _as_trimmed_string(payload.get("reason"))
    owner = _as_trimmed_string(payload.get("owner"))
    requested_expires_at = _as_trimmed_string(payload.get("requestedExpiresAt"))
    if not requested_by or not reason or not owner or not requested_expires_at:
        raise ValueError("Guard exception request requires requester, owner, reason, and expiry.")
    source_receipt_id = _as_trimmed_string(payload.get("sourceReceiptId"))
    source_review_item_id = _as_trimmed_string(payload.get("sourceReviewItemId"))
    if not source_receipt_id and not source_review_item_id:
        raise ValueError("Guard exception request requires a source receipt or source review item.")
    normalized: dict[str, object] = {
        "scope": scope,
        "requestedBy": requested_by,
        "reason": reason,
        "owner": owner,
        "requestedExpiresAt": requested_expires_at,
    }
    for key in (
        "harness",
        "artifactId",
        "publisher",
        "sourceReceiptId",
        "sourceReviewItemId",
        "projectId",
        "workspaceId",
        "workingDirectory",
        "teamId",
        "stepUpChallengeId",
    ):
        value = _as_trimmed_string(payload.get(key))
        if value is not None:
            normalized[key] = value
    if not _scope_selector_present(normalized):
        raise ValueError("Guard exception request must include a selector for its scope.")
    return normalized


def _guard_cloud_exception_sync_request(
    store: GuardStore,
    *,
    auth_context: dict[str, object] | None,
    data: bytes | None,
    invalid_response_message: str,
    route: str = "exception_requests",
) -> dict[str, object]:
    from codex_plugin_scanner.guard.runtime import cloud_bundle_sync
    from codex_plugin_scanner.guard.runtime.runner import (
        GuardSyncAuthorizationExpiredError,
        GuardSyncNotConfiguredError,
        _resolve_guard_sync_auth_context,
        _sync_http_error_message,
        _sync_url_error_message,
        prepare_guard_cloud_connect_authorization,
    )

    try:
        prepare_guard_cloud_connect_authorization(store)
        resolved_auth_context = auth_context if auth_context is not None else _resolve_guard_sync_auth_context(store)
    except GuardSyncAuthorizationExpiredError as error:
        raise CloudExceptionRequestError(str(error), status=401) from error
    except GuardSyncNotConfiguredError as error:
        raise CloudExceptionRequestError(str(error), status=401) from error
    sync_url = str(resolved_auth_context["sync_url"])
    if route == "exception_requests":
        request_url = normalized_cloud_exception_requests_url(sync_url)
    else:
        try:
            request_url = derived_sync_url(route, sync_url)
        except NativeRunnerAuthorityError as error:
            raise CloudExceptionRequestError(
                "Guard could not reach its local runtime to route the exception request.", status=502
            ) from error
    try:
        response = cloud_bundle_sync.cloud_json_request(
            resolved_auth_context,
            url=request_url,
            body=data,
            timeout_seconds=30,
            retry_timeout_seconds=45,
        )
    except urllib.error.HTTPError as error:
        status = error.code if error.code in {400, 401, 403, 409, 422} else 502
        raise CloudExceptionRequestError(_sync_http_error_message(error), status=status) from error
    except OSError as error:
        raise CloudExceptionRequestError(_sync_url_error_message(error), status=502) from error
    if not isinstance(response, dict):
        raise CloudExceptionRequestError(invalid_response_message, status=502)
    return response


def submit_cloud_exception_request(
    store: GuardStore,
    payload: dict[str, object],
    *,
    auth_context: dict[str, object] | None = None,
) -> dict[str, object]:
    normalized = validate_cloud_exception_request_payload(payload)
    return _guard_cloud_exception_sync_request(
        store,
        auth_context=auth_context,
        data=json.dumps(normalized).encode("utf-8"),
        invalid_response_message="Guard Cloud exception request returned an invalid response.",
    )


def fetch_cloud_exception_requests(
    store: GuardStore,
    *,
    auth_context: dict[str, object] | None = None,
) -> dict[str, object]:
    return _guard_cloud_exception_sync_request(
        store,
        auth_context=auth_context,
        data=None,
        invalid_response_message="Guard Cloud exception request list returned an invalid response.",
    )


def file_supply_chain_exception_requests(
    store: GuardStore,
    requests: list[dict[str, object]],
) -> dict[str, object]:
    """File the package exception requests the native protect plan chose.

    Returns the dashboard page an admin approves them on and one entry per
    filed request. Guard Cloud returns a still-pending duplicate instead of
    filing it twice, so a retried install does not pile up requests.
    """
    from codex_plugin_scanner.guard.runtime.runner import _resolve_guard_sync_auth_context

    auth_context = _resolve_guard_sync_auth_context(store)
    filed: list[dict[str, object]] = []
    for request in requests:
        # One failed package must not hide the requests Cloud already accepted.
        try:
            response = _guard_cloud_exception_sync_request(
                store,
                auth_context=auth_context,
                data=json.dumps(request).encode("utf-8"),
                invalid_response_message="Guard Cloud package exception request returned an invalid response.",
                route="supply_chain_exceptions",
            )
        except Exception as error:  # best effort per package; the install stays blocked
            _LOGGER.debug("package exception request not filed: %s", error)
            continue
        item = response.get("item")
        request_id = item.get("requestId") if isinstance(item, dict) else None
        filed.append(
            {
                "request_id": request_id if isinstance(request_id, str) else None,
                "package": request.get("packageName"),
                "version": request.get("packageVersion"),
                "reused": response.get("reused") is True,
            }
        )
    try:
        review_url = derived_sync_url("supply_chain_exceptions_review", str(auth_context["sync_url"]))
    except NativeRunnerAuthorityError:
        review_url = None
    return {"review_url": review_url, "requests": filed}
