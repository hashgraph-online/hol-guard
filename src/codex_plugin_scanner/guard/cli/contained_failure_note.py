"""How the Python contained sink ends a failed run: recorded with Guard and told to the agent.

The native sink records its own failures (``contained_workspace_sink_failure_record.rs``).
Calls it cannot reproduce still run through ``guard execute-contained-test``; this hands
their failures to the same resident operation, so neither route leaves only an exit
status in the agent's terminal.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..store import GuardStore

# The kind recorded when the sink stopped before any receipt named one.
UNAUTHORIZED_KIND = "unauthorized"
# The same notes the native sink prints. Neither says what ran: an approved host step
# can finish before a later one fails, and the reason above says what to retry.
RECORDED = (
    "HOL Guard recorded this contained run failure. Follow the note above; if the action "
    "fails the same way again, run `hol-guard doctor` and report the reason code."
)
UNRECORDED = (
    "HOL Guard could not record this contained run failure. Follow the note above, and "
    "run `hol-guard doctor` to check the Guard runtime."
)


def receipt_kind(receipt: object) -> str | None:
    """The containment kind an authority answer names."""
    if isinstance(receipt, Mapping):
        kind = receipt.get("required_execution_profile")
        if isinstance(kind, str) and kind:
            return kind
    return None


def record_contained_failure(
    store: GuardStore,
    *,
    harness: str,
    kind: str | None,
    reason_code: str,
    exit_code: int,
    payload: Mapping[str, object] | None,
) -> bool:
    """Record the failure through the resident and print what to do next; whether it was recorded."""
    from ..resident_evidence_client import ResidentEvidenceClient

    fields: dict[str, object] = {
        "harness": harness,
        "kind": kind or UNAUTHORIZED_KIND,
        "reason_code": reason_code,
        "exit_code": exit_code,
    }
    if payload is not None:
        fields["payload"] = dict(payload)
    try:
        recorded = ResidentEvidenceClient(store=store).submit_contained_failure(**fields)
    except Exception:
        # Recording is the extra step: whatever stops it, the agent still gets the
        # failure's own reason and exit status, and the note says it was not recorded.
        recorded = False
    print(RECORDED if recorded else UNRECORDED, file=sys.stderr)
    return recorded
