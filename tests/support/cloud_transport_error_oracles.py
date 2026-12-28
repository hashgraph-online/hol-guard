"""Synthetic transport error responses for Cloud runner test doubles.

The native cloud-event-sync command owns real retries and OAuth outcomes.
These helpers translate mocked urllib failures into the current native response
contract so tests can exercise the installed runner without network requests.
The module is not installed and is never a runtime fallback.
"""

from __future__ import annotations

import errno
import socket
import urllib.error

from codex_plugin_scanner.guard.runtime.sync_retry_delay import parse_retry_after_value

_UNREACHABLE_NETWORK_ERRNOS = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENETDOWN})
_MANAGED_PROXY_REQUEST_FAILED = "managed_proxy_request_failed"


def _is_guard_cloud_unreachable_error(error: OSError) -> bool:
    """Return whether a sync request failed because Guard Cloud was offline, not misconfigured.

    Refused or reset connections, unreachable hosts or networks, DNS failures and
    timeouts clear up on their own, so the caller can offer a retry, including
    when they happen behind a managed proxy. TLS verification failures are not
    included.
    """
    if _is_network_outage_error(error):
        return True
    if getattr(error, "reason", None) != _MANAGED_PROXY_REQUEST_FAILED:
        return False
    # A managed proxy keeps the transport failure only in the urllib3 error it
    # wraps, which nests it under reason, original_error or either chain link.
    pending: list[BaseException] = [error]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if current is not error and isinstance(current, OSError) and _is_network_outage_error(current):
            return True
        for attribute in ("reason", "original_error", "__cause__", "__context__"):
            nested = getattr(current, attribute, None)
            if isinstance(nested, BaseException):
                pending.append(nested)
    return False


def _is_network_outage_error(error: OSError) -> bool:
    if _is_timeout_error(error):
        return True
    reason = getattr(error, "reason", error)
    if isinstance(reason, ConnectionError | socket.gaierror):
        return True
    return isinstance(reason, OSError) and reason.errno in _UNREACHABLE_NETWORK_ERRNOS


def _is_timeout_error(error: OSError) -> bool:
    if isinstance(error, TimeoutError | socket.timeout):
        return True
    reason = getattr(error, "reason", error)
    if isinstance(reason, TimeoutError | socket.timeout):
        return True
    reason_text = str(reason).strip().lower()
    if not reason_text:
        return False
    return reason_text == "timed out" or reason_text.endswith(" timed out") or "timed out" in reason_text


def _cloud_edge_block_from_http_error(error: urllib.error.HTTPError) -> str | None:
    """The edge-block message, if Cloudflare answered instead of Guard Cloud."""
    from codex_plugin_scanner.guard.runtime.runner import _cloud_http_error

    return _cloud_http_error(error).edge_block


def parse_retry_after_header(error: urllib.error.HTTPError) -> int:
    """Parse the Retry-After header from a 429 response. Returns seconds to wait."""
    return parse_retry_after_value(error.headers.get("Retry-After") if error.headers else None)
