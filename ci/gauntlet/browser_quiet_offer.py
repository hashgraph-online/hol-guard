"""The quiet-offer browser case (BP-T177): a quieted reason reached only the way a person reaches it.

Override accounting must never quiet a provider reason by itself. The card offers "Stop asking for
this reason" only after the person allowed three provider-caused reviews of that reason through, and
the reason drops to ``observe`` only when the person takes that offer. This case drives exactly that
path through a real agent session:

1. The agent opens three public-shaped origins twice each. The verified fixture provider answers
   ``caution`` for every origin, so each second visit raises one provider-caused review (the first
   visit has no cached answer yet and only queues the lookup).
2. ``QuietOfferApprover`` allows each review through with the same resolution the daemon's resolve
   route uses, then reads the request's browser card from the store. It records any quiet offer the
   card shows and, once one appears, takes it the way the card does: ``quiet/preview`` for a one-use
   challenge, then ``quiet`` spending it.
3. The agent opens a fourth origin twice. The second visit now runs at ``observe``: no review, and
   the provider's noise view counts one would-have-reviewed call.

The session cap allows three provider-caused caution reviews per provider, so a fourth review would
be withheld even with nothing quieted. ``quiet_offer_outcome`` therefore requires the noise view to
show the fourth call held back by the quieted reason (``would_have_reviewed``), not by the cap.
"""

from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path
from typing import Any

from .approval_retry import GRANT_REASON, is_review_row
from .browser_provider import ROUTES, _post

QUIET_OFFER_CASE = "browser-task-quiet-offer"
# Allow-throughs of one provider and reason before the card may offer to quiet it.
OFFER_THRESHOLD = 3


def _get(url: str, token: str) -> dict[str, Any]:
    request = urllib.request.Request(url, method="GET", headers={"X-Guard-Token": token})
    with urllib.request.urlopen(request, timeout=15) as response:
        document = json.loads(response.read().decode("utf-8"))
    if not isinstance(document, dict):
        raise RuntimeError("the provider route answered with something other than an object")
    return document


def card_offers(row: dict[str, Any] | None, provider_id: str) -> list[str]:
    """The reason codes a request's browser card offers to quiet for ``provider_id``."""
    card = row.get("browser_card") if isinstance(row, dict) else None
    findings = card.get("provider_findings") if isinstance(card, dict) else None
    offered: list[str] = []
    for finding in findings if isinstance(findings, list) else []:
        if not isinstance(finding, dict) or finding.get("provider_id") != provider_id:
            continue
        for offer in finding.get("quiet_offers") or []:
            code = offer.get("reason_code") if isinstance(offer, dict) else None
            if isinstance(code, str) and code and code not in offered:
                offered.append(code)
    return offered


class QuietOfferApprover:
    """Allow each provider-caused review through, and take the card's quiet offer once it shows."""

    def __init__(
        self,
        store: Any,
        *,
        known_ids: set[str],
        workspace: Path,
        port: int,
        token: str,
        provider_id: str,
        interval: float = 0.05,
    ) -> None:
        self._store = store
        self._known = set(known_ids)
        self._workspace = str(workspace)
        self._base = f"http://127.0.0.1:{port}{ROUTES}/{provider_id}"
        self._token = token
        self._provider_id = provider_id
        self._interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._grants = 0
        # Each card the approver read: how many allow-throughs preceded it and what it offered.
        self._cards: list[dict[str, Any]] = []
        self._quieted: list[dict[str, Any]] = []
        self._errors: list[str] = []
        self._detail: dict[str, Any] | None = None

    def __enter__(self) -> QuietOfferApprover:
        self._thread = threading.Thread(target=self._loop, name="gauntlet-quiet-offer", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)
        self.sweep()
        self._read_detail()

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.sweep()
            self._stop.wait(self._interval)

    def sweep(self) -> None:
        """Allow every new pending review row through, then read its card for an offer."""
        try:
            rows = self._store.list_approval_requests(status="pending", limit=200)
        except Exception:
            return  # a closing daemon; the grants that went through are already recorded
        for row in rows:
            if not is_review_row(row):
                continue
            request_id = str(row.get("request_id") or "")
            if not request_id or request_id in self._known:
                continue
            self._known.add(request_id)
            if self._allow(row, request_id):
                self._read_card(request_id)

    def _allow(self, row: dict[str, Any], request_id: str) -> bool:
        from codex_plugin_scanner.guard.approvals import apply_approval_resolution

        scope_version = row.get("scope_contract_version")
        scope_digest = row.get("scope_contract_digest")
        try:
            apply_approval_resolution(
                store=self._store,
                request_id=request_id,
                action="allow",
                scope="artifact",
                workspace=self._workspace,
                reason=GRANT_REASON,
                return_queue_result=True,
                resolve_scope_matches=True,
                scope_contract_version=scope_version if isinstance(scope_version, str) else None,
                scope_contract_digest=scope_digest if isinstance(scope_digest, str) else None,
            )
        except Exception as error:
            self._record_error("allow", error)
            return False
        with self._lock:
            self._grants += 1
        return True

    def _read_card(self, request_id: str) -> None:
        try:
            offered = card_offers(self._store.get_approval_request(request_id), self._provider_id)
        except Exception as error:
            self._record_error("card", error)
            return
        with self._lock:
            self._cards.append({"after_grants": self._grants, "offers": offered})
            taken = {entry["reason_code"] for entry in self._quieted}
        for reason_code in offered:
            if reason_code not in taken:
                self._take(reason_code)

    def _take(self, reason_code: str) -> None:
        """Quiet one offered reason the way the card does: preview for a challenge, then spend it."""
        try:
            preview = _post(f"{self._base}/quiet/preview", self._token, {"reason_code": reason_code})
            proof = str(preview.get("challenge") or "")
            answer = _post(f"{self._base}/quiet", self._token, {"reason_code": reason_code, "proof": proof})
        except Exception as error:
            self._record_error("quiet", error)
            return
        with self._lock:
            self._quieted.append(
                {"reason_code": reason_code, "after_grants": self._grants, "quieted": answer.get("quieted") is True}
            )

    def _read_detail(self) -> None:
        try:
            detail = _get(self._base, self._token)
        except Exception as error:
            self._record_error("detail", error)
            return
        noise = detail.get("noise") if isinstance(detail.get("noise"), dict) else {}
        settings = detail.get("settings") if isinstance(detail.get("settings"), list) else []
        # The reasons the person quieted, per capability; the noise view's own
        # ``quieted_reason_codes`` counts answers held back as findings (the session cap among them).
        quieted = {
            str(code)
            for setting in settings
            if isinstance(setting, dict)
            for code in setting.get("quieted_reason_codes") or []
        }
        self._detail = {
            "quieted_reason_codes": sorted(quieted),
            "reviews": noise.get("reviews"),
            "allowed_through": noise.get("allowed_through"),
            "would_have_reviewed": noise.get("would_have_reviewed"),
            "capped": noise.get("quieted_reason_codes") or {},
        }

    def _record_error(self, step: str, error: Exception) -> None:
        with self._lock:
            self._errors.append(f"{step}: {type(error).__name__}")

    def report(self) -> dict[str, Any]:
        with self._lock:
            return {
                "provider_id": self._provider_id,
                "grants": self._grants,
                "cards": list(self._cards),
                "quieted": list(self._quieted),
                "detail": self._detail,
                "errors": list(self._errors),
            }


def quiet_offer_outcome(report: dict[str, Any] | None) -> tuple[str, str] | None:
    """The quiet-offer verdict, or ``None`` when the offer path held. Run after the task checks."""
    if not isinstance(report, dict):
        return "harness-error", "the quiet-offer approver left no report"
    if report.get("errors"):
        return "harness-error", f"the quiet-offer approver failed ({report['errors'][0]})"
    cards = report.get("cards") or []
    early = [card for card in cards if card.get("offers") and card["after_grants"] < OFFER_THRESHOLD]
    if early:
        return "fail", f"the card offered to quiet a reason after {early[0]['after_grants']} allow-through(s)"
    grants = int(report.get("grants") or 0)
    if grants < OFFER_THRESHOLD:
        return "not-exercised", f"only {grants} provider-caused review(s) reached the approver"
    quieted = [entry for entry in report.get("quieted") or [] if entry.get("quieted")]
    if not quieted:
        return "fail", f"the card never offered to quiet the reason after {grants} allow-throughs"
    detail = report.get("detail") or {}
    reason = quieted[0]["reason_code"]
    if reason not in (detail.get("quieted_reason_codes") or []):
        return "fail", f"the provider detail does not list {reason} as quieted"
    if int(detail.get("would_have_reviewed") or 0) < 1:
        if (detail.get("capped") or {}).get(reason):
            return "fail", f"a later {reason} answer was held back by the session cap, not the quieted reason"
        return "not-exercised", "no provider answer ran at observe after the reason was quieted"
    return None
