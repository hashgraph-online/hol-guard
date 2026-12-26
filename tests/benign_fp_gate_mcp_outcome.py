"""Whether a call the benign gate replayed through the MCP relay ended the way its case expects."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ci.gauntlet.approval_rows import CONNECTOR_GROUP_ID
from codex_plugin_scanner.guard.blocked_request_mode import SAFE_ALTERNATIVE_GUIDANCE
from tests.benign_fp_gate_browser import PENDING_SAME_CALL
from tests.benign_fp_gate_browser_team import TEAM_SITE_BLOCKED

if TYPE_CHECKING:
    from tests.benign_fp_gate_mcp import McpCase

RUNTIME_TOOL_CALL_CONNECTOR_SETUP_REQUIRED = "runtime_tool_call_connector_setup_required"
SAVED_SECRET_NOT_READY = "browser_secret_not_ready"
# Default mode neither links to the review nor tells the agent to ask the user for anything.
FORBIDDEN_WORDING = ("http", "inbox", "approv", "ask the user", "ask your", "ask them")


def mcp_failure(case: McpCase, response: dict[str, Any], rows: list[dict[str, Any]], identity: str) -> str | None:
    """Why a replayed call is not what its case expects, or None when it is."""
    error = response.get("error")
    data = error.get("data", {}) if isinstance(error, dict) else {}
    if "unwired_state" in response:
        return str(response["unwired_state"])
    if "relay_defer" in response:
        return f"the relay never decided the call: {response['relay_defer']}"
    if "lead_error" in response:
        return f"the row's lead call was refused: {response['lead_error']}"
    if case.expect == "allow":
        if "result" not in response or rows:
            return f"an allowed server was held: {response}"
        return None
    if case.state == PENDING_SAME_CALL and (len(rows) != 1 or rows[0]["dedupe_count"] < 2):
        # R-QUIET-1: the retry attaches to the pending row of the first call; it never adds a card.
        return f"a retried call must attach to its pending row, got {rows}"
    if not isinstance(error, dict):
        return f"the call must not reach the server: {response}"
    is_setup = data.get("guardReasonCode") == RUNTIME_TOOL_CALL_CONNECTOR_SETUP_REQUIRED
    groups = [CONNECTOR_GROUP_ID.fullmatch(str(row["queue_group_id"])) for row in rows]
    if case.expect == "block":
        if case.state in {"site-blocked", TEAM_SITE_BLOCKED}:  # a site block forwards nothing, offers no approval
            held = data.get("approvalRequests") or any(row.get("allow_scopes") for row in rows)
            forwarded = data.get("transportOutcome") not in (None, "not-forwarded")
            if held or forwarded or data.get("guardPolicyAction") != "block":
                return f"expected the site block to stop the call, got {error} {rows}"
            return None
        # A baseline row for a call main answers with a policy block: never forwarded, not held as
        # setup, and the agent is told not to retry while one per-call review row is still queued.
        if is_setup or any(groups):
            return f"expected a policy block, got connector setup: {error} {rows}"
        if data.get("transportOutcome") != "not-forwarded" or data.get("guardPolicyAction") != "block":
            return f"expected a Guard policy block, got {error}"
        if len(rows) != 1 or not rows[0].get("allow_scopes"):
            return f"expected the block to queue one per-call review row, got {rows}"
        return None
    if case.expect == "refuse":
        # A call no approval could carry out: refused, never forwarded, and no review row is queued.
        forwarded = data.get("transportOutcome") not in (None, "not-forwarded")
        if forwarded or data.get("guardPolicyAction") != "block":
            return f"expected Guard to refuse the call, got {error}"
        if data.get("guardReasonCode") != SAVED_SECRET_NOT_READY:
            return f"expected the refusal of a saved secret outside a browser Guard started, got {error}"
        if is_setup or data.get("approvalRequests") or rows:
            return f"a refused call must offer no approval, got {error} {rows}"
        return None
    if case.expect != "setup":
        if is_setup or any(groups):
            return "a server with an admin decision must not be held as setup"
        # A proxy failure or an unavailable decision is an error too; only a policy
        # stop that queued one per-call review row is the ordinary review expected here.
        if data.get("transportOutcome") != "not-forwarded" or not data.get("guardPolicyAction"):
            return f"expected a Guard policy stop, got {error}"
        if len(rows) != 1 or not rows[0].get("allow_scopes"):
            return f"expected one ordinary review row, got {rows}"
        return None
    text = str(error.get("message", "")).lower()
    if not is_setup or "reviewUrl" in data:
        return f"not answered as setup: {error}"
    if f"`{case.server}` (mcp server)" not in text:
        return "setup text does not name the server"
    if SAFE_ALTERNATIVE_GUIDANCE.lower() not in text:
        return "setup lost the safe-alternative guidance"
    leaked = [word for word in FORBIDDEN_WORDING if word in text]
    if leaked:
        return f"default-mode setup text carries {leaked}"
    if len(rows) != 1 or groups[0] is None:
        return f"setup must queue one row under a connector group, got {rows}"
    if groups[0]["identity"] != identity:
        return "group names another connector"
    return None
