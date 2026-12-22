"""HTTPS probing pinned to an already validated network address."""

from __future__ import annotations

import http.client
import math
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime


@dataclass(frozen=True, slots=True)
class PinnedHTTPSResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    body_truncated: bool
    body_complete: bool = True


def rate_limit_details(response: PinnedHTTPSResponse) -> dict[str, int]:
    """Keep the optional Retry-After delay without copying response headers."""
    values = [value.strip(" \t") for name, value in response.headers if name.lower() == "retry-after"]
    if len(values) != 1:
        return {}
    value = values[0]
    if value.isascii() and value.isdecimal():
        digits = value.lstrip("0") or "0"
        if len(digits) > 16:
            return {}
        seconds = int(digits)
        if seconds > 2**53 - 1:
            return {}
    else:
        try:
            retry_at = parsedate_to_datetime(value)
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            seconds = max(0, math.ceil((retry_at - datetime.now(timezone.utc)).total_seconds()))
        except (ValueError, TypeError, OverflowError):
            return {}
    return {"retryAfterSeconds": seconds}


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, port: int, address: str, *, deadline: float) -> None:
        self._tls_context = ssl.create_default_context()
        super().__init__(hostname, port, timeout=_remaining_seconds(deadline), context=self._tls_context)
        self._pinned_address = address
        self._deadline = deadline

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._pinned_address, self.port),
            _remaining_seconds(self._deadline),
        )
        try:
            raw_socket.settimeout(_remaining_seconds(self._deadline))
            self.sock = self._tls_context.wrap_socket(raw_socket, server_hostname=self.host)
        except BaseException:
            raw_socket.close()
            raise


def _remaining_seconds(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("HTTPS probe exceeded its total deadline")
    return remaining


def resolve_host_addresses(hostname: str, port: int, *, timeout_seconds: float) -> tuple[str, ...]:
    """Resolve a hostname without allowing the platform resolver to overrun the caller's deadline."""
    resolved: list[tuple[str, ...]] = []
    errors: list[Exception] = []
    finished = threading.Event()

    def resolve() -> None:
        try:
            records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            resolved.append(tuple(str(item[4][0]).split("%", 1)[0] for item in records if item[4]))
        except Exception as error:
            errors.append(error)
        finally:
            finished.set()

    threading.Thread(target=resolve, name="hol-guard-dns", daemon=True).start()
    if not finished.wait(max(timeout_seconds, 0.0)):
        raise TimeoutError("hostname resolution exceeded its deadline")
    if errors:
        raise errors[0]
    return resolved[0] if resolved else ()


def probe_pinned_https(
    parsed: urllib.parse.ParseResult,
    addresses: tuple[str, ...],
    *,
    timeout_seconds: float,
) -> int:
    """Issue one bounded GET without redirects or a second hostname resolution."""
    return probe_pinned_https_response(
        parsed,
        addresses,
        timeout_seconds=timeout_seconds,
        max_body_bytes=0,
    ).status


def probe_pinned_https_response(
    parsed: urllib.parse.ParseResult,
    addresses: tuple[str, ...],
    *,
    timeout_seconds: float,
    max_body_bytes: int = 32 * 1024,
) -> PinnedHTTPSResponse:
    """Issue one bounded GET and return redaction-ready response metadata."""
    hostname = parsed.hostname
    if hostname is None or not addresses:
        raise ValueError("validated HTTPS hostname and address are required")
    port = parsed.port or 443
    target = urllib.parse.urlunparse(("", "", parsed.path or "/", parsed.params, parsed.query, ""))
    deadline = time.monotonic() + timeout_seconds
    last_error: OSError | ssl.SSLError | None = None
    for address in addresses:
        connection = _PinnedHTTPSConnection(hostname, port, address, deadline=deadline)
        try:
            connection.timeout = _remaining_seconds(deadline)
            connection.request("GET", target)
            if connection.sock is not None:
                connection.sock.settimeout(_remaining_seconds(deadline))
            response = connection.getresponse()
            declared_length = response.length
            if max_body_bytes > 0 and response.status != 429:
                body_parts: list[bytes] = []
                body_length = 0
                while body_length < max_body_bytes + 1:
                    if connection.sock is not None:
                        connection.sock.settimeout(_remaining_seconds(deadline))
                    part = response.read(1)
                    if not part:
                        break
                    body_parts.append(part)
                    body_length += len(part)
                body = b"".join(body_parts)
            else:
                body = b""
            body_truncated = len(body) > max_body_bytes if max_body_bytes > 0 else False
            body_complete = body_truncated is False and (declared_length is None or len(body) >= declared_length)
            return PinnedHTTPSResponse(
                status=response.status,
                headers=tuple((str(name).lower(), str(value).strip()) for name, value in response.getheaders()),
                body=body[:max_body_bytes],
                body_truncated=body_truncated,
                body_complete=body_complete,
            )
        except (OSError, ssl.SSLError) as error:
            last_error = error
        finally:
            connection.close()
    if last_error is not None:
        raise last_error
    raise OSError("no validated HTTPS address was reachable")
