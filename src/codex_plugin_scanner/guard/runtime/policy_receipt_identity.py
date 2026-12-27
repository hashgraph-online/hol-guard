"""Select policy receipt identities for the installed and paired protocols."""

from __future__ import annotations

from collections.abc import Callable

from ..policy_bundle_delivery import reportable_policy_bundle_acknowledgement
from ..policy_bundle_v2 import POLICY_BUNDLE_V2_CONTRACT
from ..store import GuardStore
from .extension_control_authority import ExtensionControlAuthorityView
from .policy_bundle_failure_ack import cached_bundle_failure_acknowledgement, failed_acknowledgement


def _failure_device_id(previous: object, bundle: object, installation: str, machine: str) -> str:
    # Native retracts an applied bundle via the legacy protocol. New v2
    # failures and progress updates belong to the paired runtime instead.
    if (
        isinstance(previous, dict)
        and previous
        and (previous.get("status") == "applied" or previous.get("contractVersion") != POLICY_BUNDLE_V2_CONTRACT)
    ):
        return installation
    if isinstance(bundle, dict) and bundle.get("contractVersion") == POLICY_BUNDLE_V2_CONTRACT:
        return machine
    return installation


def clear_policy_bundle_authority_reporting_failure(
    store: GuardStore,
    now: str,
    *,
    policy_bundle_last_error: dict[str, object],
    managed_controls_publish: Callable[[ExtensionControlAuthorityView, Callable[[], None]], object] | None,
    runtime_device_id: str,
    device_id: str,
    device_name: str,
    policy_bundle: object,
    reason: str | None,
) -> None:
    """Clear remote authority and leave a ``failed`` acknowledgement for Cloud."""

    store.clear_policy_bundle_authority(
        now,
        policy_bundle_last_error=policy_bundle_last_error,
        managed_controls_publish=managed_controls_publish,
        policy_bundle_ack=lambda stored: failed_acknowledgement(
            stored,
            policy_bundle=policy_bundle,
            reason=reason,
            device_id=_failure_device_id(stored, policy_bundle, device_id, runtime_device_id),
            device_name=device_name,
            synced_at=now,
        ),
    )


def validated_policy_bundle_acknowledgement(
    store: GuardStore,
    *,
    runtime_device_id: str,
    device_id: str,
    device_name: str,
    validate: Callable[[GuardStore, object], tuple[dict[str, object] | None, str | None]],
    validated_bundle: Callable[[], dict[str, object] | None],
) -> dict[str, object] | None:
    acknowledgement = store.get_sync_payload("policy_bundle_ack")
    if not isinstance(acknowledgement, dict):
        return None
    # Omit a stale installation or previous pairing before failure handling.
    # Only a fresh validation can establish application on another machine.
    if (
        acknowledgement.get("contractVersion") == POLICY_BUNDLE_V2_CONTRACT
        and "deliveryId" not in acknowledgement
        and acknowledgement.get("deviceId") != runtime_device_id
    ):
        return None
    # A cached bundle that no longer validates is reported as failed, never as
    # the applied state Guard stopped enforcing.
    failure = cached_bundle_failure_acknowledgement(
        store,
        acknowledgement=acknowledgement,
        device_id=_failure_device_id(acknowledgement, acknowledgement, device_id, runtime_device_id),
        device_name=device_name,
        validate=validate,
    )
    if failure is not None:
        return failure or None
    return reportable_policy_bundle_acknowledgement(
        acknowledgement,
        device_id=device_id,
        device_name=device_name,
        validated_bundle=validated_bundle,
    )
