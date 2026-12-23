"""Native store methods for the rows a cached policy bundle is judged against."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from .store_policy_trust_bundle_pages import (
    CHANGED,
    UNBOUND,
    bundle_page_unavailable,
    bundle_pages_available,
    read_deferred_bundle,
)


class _NativeStore(Protocol):
    def _native_store_call(
        self, method: str, args: Mapping[str, object], *, busy_timeout_seconds: float | None = None
    ) -> Any: ...

    def get_sync_payload(self, state_key: str) -> dict[str, object] | list[object] | None: ...


# A sync landing between the deferred bundle read and its confirming snapshot
# is retried this many times before the read gives up.
_DEFERRED_BUNDLE_ATTEMPTS = 3


def _row(value: object) -> dict[str, object] | list[object] | None:
    if isinstance(value, (dict, list)):
        return value
    return None


def _workspace_id(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value
    return None


@dataclass(frozen=True)
class PolicyBundleTrustRows:
    """The cached bundle, the keyrings and checkpoint that judge it, its workspace and delivery rows.

    Every field holds the stored object or list, or ``None`` when the row is
    absent or not an object or list. A keyring, checkpoint or provenance row
    that is not JSON raises ``PolicyTrustRowUnreadableError``, as
    ``get_sync_payload`` raised for it.
    """

    policy_bundle: dict[str, object] | list[object] | None = None
    policy_bundle_keyring: dict[str, object] | list[object] | None = None
    acceptance_checkpoint: dict[str, object] | list[object] | None = None
    managed_keyring_provenance: dict[str, object] | list[object] | None = None
    supply_chain_keyring: dict[str, object] | list[object] | None = None
    review_verification_keyring: dict[str, object] | list[object] | None = None
    policy_bundle_ack: dict[str, object] | list[object] | None = None
    sync_summary: dict[str, object] | list[object] | None = None
    policy_bundle_last_error: dict[str, object] | list[object] | None = None
    workspace_id: str | None = None

    @classmethod
    def from_native(cls, answer: object, *, policy_bundle: object = None) -> PolicyBundleTrustRows:
        """The view from a native answer; ``policy_bundle`` fills in a bundle the answer deferred."""

        if not isinstance(answer, dict):
            raise RuntimeError("native policy_bundle_trust_rows returned no answer")
        unreadable = answer.get("unreadable_rows")
        if unreadable:
            # A keyring, checkpoint or provenance row that is not JSON would
            # otherwise read as absent and drop a stored key restriction.
            raise PolicyTrustRowUnreadableError(f"policy trust rows are not JSON: {unreadable}")
        bundle = policy_bundle if answer.get("policy_bundle_deferred") is True else answer.get("policy_bundle")
        return cls(
            policy_bundle=_row(bundle),
            policy_bundle_keyring=_row(answer.get("policy_bundle_keyring")),
            acceptance_checkpoint=_row(answer.get("acceptance_checkpoint")),
            managed_keyring_provenance=_row(answer.get("managed_keyring_provenance")),
            supply_chain_keyring=_row(answer.get("supply_chain_keyring")),
            review_verification_keyring=_row(answer.get("review_verification_keyring")),
            policy_bundle_ack=_row(answer.get("policy_bundle_ack")),
            sync_summary=_row(answer.get("sync_summary")),
            policy_bundle_last_error=_row(answer.get("policy_bundle_last_error")),
            workspace_id=_workspace_id(answer.get("workspace_id")),
        )


class PolicyTrustRowUnreadableError(ValueError):
    """A stored keyring, checkpoint or provenance row is not JSON; nothing is judged against it."""


class PolicyTrustRowsUnstableError(RuntimeError):
    """The trust rows kept changing while an oversized bundle was read; nothing was judged, so a retry is safe."""


_BUNDLE_KEYS = {"current": "policy_bundle", "last_good": "policy_bundle_last_good"}


def _deferred_bundle(store: _NativeStore, role: str) -> object:
    """The bundle row read on its own; an unreadable row is absent, as the native reader treats it."""

    try:
        return store.get_sync_payload(_BUNDLE_KEYS[role])
    except ValueError:
        return None


class StorePolicyTrustRowsMixin:
    """One consistent read of the policy bundle trust rows, and the Review keyring write."""

    def policy_bundle_trust_rows(
        self: _NativeStore,
        *,
        keys_only: bool = False,
        last_good: bool = False,
    ) -> PolicyBundleTrustRows:
        """The bundle and every row it is judged against, read in one snapshot.

        ``keys_only`` leaves the bundle out for readers that need only the
        keyrings. ``last_good`` puts the last good bundle in ``policy_bundle``
        instead of the current one. A bundle too large for one native reply is
        read in content-bound native pages on capable runtimes, or with the
        previous-runtime compatibility read; a second snapshot must match the first, so the
        bundle and its keyrings, checkpoint and workspace still come from the
        same sync.
        """

        if keys_only:
            return PolicyBundleTrustRows.from_native(
                self._native_store_call("policy_bundle_trust_rows", {"keys_only": True})
            )
        role = "last_good" if last_good else "current"
        args: dict[str, object] = {"bundle": role}
        use_pages = bundle_pages_available()
        # Old owners of a shared home know the legacy method but answer it with
        # a legacy stamp. A versioned snapshot read instead gets the explicit
        # unknown-method response that permits the native isolated-read path.
        method = "policy_bundle_trust_rows_paged" if use_pages else "policy_bundle_trust_rows"
        for _attempt in range(_DEFERRED_BUNDLE_ATTEMPTS):
            answer = self._native_store_call(method, args)
            if not isinstance(answer, dict) or answer.get("policy_bundle_deferred") is not True:
                return PolicyBundleTrustRows.from_native(answer)
            if use_pages:
                bundle = read_deferred_bundle(self, role, answer.get("policy_bundle_stamp"))
                if bundle is CHANGED:
                    continue
            else:
                bundle = _deferred_bundle(self, role)
            if self._native_store_call(method, args) == answer:
                if bundle is UNBOUND:
                    raise bundle_page_unavailable()
                return PolicyBundleTrustRows.from_native(answer, policy_bundle=bundle)
        raise PolicyTrustRowsUnstableError("policy bundle trust rows kept changing while the bundle was read")

    def record_review_verification_keyring(self: _NativeStore, keys: Sequence[Mapping[str, object]], now: str) -> None:
        """Store the anchored Review verification keys; an empty list clears the keyring."""

        self._native_store_call(
            "record_review_verification_keyring",
            {"keys": [dict(key) if isinstance(key, Mapping) else key for key in keys], "now": now},
        )


__all__ = [
    "PolicyBundleTrustRows",
    "PolicyTrustRowUnreadableError",
    "PolicyTrustRowsUnstableError",
    "StorePolicyTrustRowsMixin",
]
