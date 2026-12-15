"""Record one failed contained run through the resident evidence writer."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from .resident_evidence_client import ResidentEvidenceClient

# A failure record is the extra step after a run that already failed, so it
# never holds that failure up for longer than this.
CONTAINED_FAILURE_TIMEOUT_SECONDS: Final = 0.5


def submit_contained_failure(client: ResidentEvidenceClient, **fields: object) -> bool:
    """Queue `harness`, `kind`, `reason_code`, `exit_code` and `payload`; whether it was queued.

    The caller is a one-shot client that never makes a second request, so it
    could not deliver the acknowledgement a store recovery owes. The resident
    keeps reporting a store failure until it is acknowledged, so the reply's
    signals are left for the daemon's long-lived client to recover and clear.
    """
    from .resident_evidence_client import _unavailable

    payload = client._call(
        {"action": "submit_contained_failure", **fields},
        timeout_seconds=CONTAINED_FAILURE_TIMEOUT_SECONDS,
    )
    queued = payload.get("queued")
    if not isinstance(queued, bool):
        raise _unavailable("resident_evidence_client_response_invalid")
    return queued
