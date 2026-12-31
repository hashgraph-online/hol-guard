"""Read a deferred policy trust bundle as content-bound resident byte pages."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any, Protocol

from .native_guard_store import GUARD_STORE_FEATURE, NativeGuardStoreUnavailable, _unavailable
from .native_runtime import native_runtime_status

BUNDLE_PAGES_FEATURE = "guard-store-policy-trust-bundle-pages-v1"
CHANGED = object()
UNBOUND = object()
_PAGE_BYTES = 512 * 1024
_INLINE_BYTES = 1024 * 1024
# The 3 MiB compact Unicode-character limit can expand at most twelvefold
# when the activation writer stores ASCII-escaped JSON with spaces.
_MAX_STORED_BYTES = 12 * 3 * 1024 * 1024
_MAX_TIMESTAMP_BYTES = 128
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class _Store(Protocol):
    def _native_store_call(self, method: str, args: Mapping[str, object]) -> Any: ...


def bundle_pages_available() -> bool:
    status = native_runtime_status()
    return bool(
        status.available
        and status.compatible
        and status.identity is not None
        and status.capabilities is not None
        and {GUARD_STORE_FEATURE, BUNDLE_PAGES_FEATURE, "resident-protocol-v2"} <= set(status.capabilities.features)
    )


def bundle_page_unavailable() -> NativeGuardStoreUnavailable:
    """No bound page answer: preserve the policy sync retryable native-outage path."""

    return _unavailable("native_guard_store_policy_bundle_page_unbound")


def _stamp(value: object, role: str) -> tuple[dict[str, object], int, str]:
    if not isinstance(value, dict) or set(value) != {"bundle", "updated_at", "bytes", "sha256"}:
        raise bundle_page_unavailable()
    length, digest = value["bytes"], value["sha256"]
    updated = value["updated_at"]
    try:
        timestamp_bytes = len(updated.encode("utf-8")) if isinstance(updated, str) else -1
    except UnicodeEncodeError as error:
        raise bundle_page_unavailable() from error
    if (
        role not in {"current", "last_good"}
        or value["bundle"] != role
        or not 0 <= timestamp_bytes <= _MAX_TIMESTAMP_BYTES
        or type(length) is not int
        or not _INLINE_BYTES < length <= _MAX_STORED_BYTES
        or not isinstance(digest, str)
        or _DIGEST.fullmatch(digest) is None
    ):
        raise bundle_page_unavailable()
    return value, length, digest


def read_deferred_bundle(store: _Store, role: str, stamp: object) -> object:
    """Join exactly the bytes of the stamp, or return CHANGED for a fresh snapshot.

    The digest is a transport correlation witness from the initial snapshot.
    A mismatch returns UNBOUND so the caller can confirm a *new* snapshot
    before retrying; an unchanged snapshot must reject it. Invalid page shape
    or native failure always raises, and no failure permits Python SQL fallback.
    """

    stamp, length, digest = _stamp(stamp, role)
    offset = 0
    assembled = bytearray()
    observed = hashlib.sha256()
    while offset < length:
        answer = store._native_store_call(
            "policy_bundle_trust_page", {"bundle": role, "stamp": stamp, "offset": offset}
        )
        if isinstance(answer, dict) and set(answer) == {"changed"} and answer["changed"] is True:
            return CHANGED
        if (
            not isinstance(answer, dict)
            or set(answer) != {"changed", "stamp", "offset", "next_offset", "page_b64"}
            or answer["changed"] is not False
            or _stamp(answer["stamp"], role)[0] != stamp
            or type(answer["offset"]) is not int
            or answer["offset"] != offset
            or type(answer["next_offset"]) is not int
            or not isinstance(answer["page_b64"], str)
        ):
            raise bundle_page_unavailable()
        expected_length = min(_PAGE_BYTES, length - offset)
        # The encoded page must fit exactly the standard padded base64 shape.
        if len(answer["page_b64"]) != 4 * ((expected_length + 2) // 3):
            raise bundle_page_unavailable()
        try:
            page = base64.b64decode(answer["page_b64"], validate=True)
        except (ValueError, binascii.Error) as error:
            raise bundle_page_unavailable() from error
        if len(page) != expected_length or answer["next_offset"] != offset + len(page):
            raise bundle_page_unavailable()
        observed.update(page)
        assembled.extend(page)
        offset = answer["next_offset"]
    if "sha256:" + observed.hexdigest() != digest:
        return UNBOUND
    try:
        text = assembled.decode("utf-8")
    except UnicodeDecodeError as error:
        raise bundle_page_unavailable() from error
    try:
        return json.loads(text)
    except ValueError:
        # The existing trust snapshot treats a malformed bundle as absent.
        # This is not a transport or keyring failure: the exact malformed
        # bytes were bound by the native read and the caller confirms the
        # final trust snapshot before publishing the result.
        return None
