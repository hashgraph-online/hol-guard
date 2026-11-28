"""Site deny memory for browser calls (BP-T064).

The native runtime offers "Block on this site", derives the selector a pick is
filed under and when it runs out, and checks it on every browser call before
any grant. Python only ships the pick and records the block it names.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

from .models import PolicyDecision
from .native_runner_authority import NativeRunnerAuthorityError, native_runner_authority

_KIND: Final = "temporary_mcp_grant"
DENY_TARGETS: Final = frozenset({"deny-site", "deny-site-group"})


@dataclass(frozen=True, slots=True)
class BrowserSiteDenySelection:
    target: str
    duration: str
    expires_at: str | None
    artifact_id: str


class _PolicyWriter(Protocol):
    def ensure_policy_integrity_ready_for_write(
        self, *, harness: str | None, approval_gate_grant: object, now: str
    ) -> object: ...

    def upsert_policy(self, decision: PolicyDecision, now: str, *, approval_gate_grant: object) -> object: ...


def parse_browser_site_deny_selection(
    request: Mapping[str, object],
    *,
    target: object,
    duration: object,
    action: str,
    scope: str,
    now: str,
    guard_home: Path | None = None,
) -> BrowserSiteDenySelection | None:
    """The resident's answer for a "Block on this site" pick, or ``None`` for any other target."""

    if not isinstance(target, str) or target not in DENY_TARGETS:
        return None
    if action != "block" or scope != "artifact":
        raise ValueError("browser_site_deny_requires_artifact_block")
    payload = native_runner_authority(
        _KIND,
        {
            "browser_intent": request.get("browser_intent"),
            "deny": {"target": target, "duration": duration, "now": now},
        },
        guard_home=guard_home,
    )
    refusal = payload.get("refusal")
    if isinstance(refusal, str) and refusal:
        raise ValueError(refusal)
    deny = payload.get("deny")
    if not isinstance(deny, dict):
        raise NativeRunnerAuthorityError("native_temporary_mcp_grant_invalid")
    texts = [deny.get(key) for key in ("target", "duration", "artifact_id")]
    expires_at = deny.get("expires_at")
    if not all(isinstance(text, str) and text for text in texts) or not (
        expires_at is None or (isinstance(expires_at, str) and expires_at)
    ):
        raise NativeRunnerAuthorityError("native_temporary_mcp_grant_invalid")
    deny_target, deny_duration, artifact_id = (str(text) for text in texts)
    return BrowserSiteDenySelection(deny_target, deny_duration, expires_at, artifact_id)


def record_browser_site_deny(
    store: _PolicyWriter,
    *,
    harness: str,
    selection: BrowserSiteDenySelection,
    reason: str | None,
    resolved_at: str,
    approval_gate_grant: object,
) -> dict[str, object]:
    """File the block the pick names, and return what the resolution reports."""

    decision = PolicyDecision(
        harness=harness,
        scope="artifact",
        action="block",
        artifact_id=selection.artifact_id,
        reason=reason,
        source="approval-gate",
        expires_at=selection.expires_at,
    )
    store.ensure_policy_integrity_ready_for_write(
        harness=harness, approval_gate_grant=approval_gate_grant, now=resolved_at
    )
    store.upsert_policy(decision, resolved_at, approval_gate_grant=approval_gate_grant)
    return {"target": selection.target, "duration": selection.duration, "expires_at": selection.expires_at}
