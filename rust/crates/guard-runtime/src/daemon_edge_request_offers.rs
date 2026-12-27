//! What an approval card may offer beside "once": a site or tool grant, a
//! block on the site, or a trusted local tool grant.
//!
//! The store keeps what a request filed, not what its card may offer, so each
//! read derives the offers. Without them the dashboard shows only the
//! once-only choices, and no one can allow or block a site from a card.

use serde_json::{Map, Value};

use crate::{browser_site_deny, local_tool_grant_op, temporary_mcp_grant};

/// Add the offers a full request row carries. A row that allows none is left as it is.
pub(crate) fn attach(approval: &mut Map<String, Value>) {
    let intent = approval.get("browser_intent").cloned().unwrap_or_default();
    let evidence = approval
        .get("scanner_evidence")
        .cloned()
        .unwrap_or_default();
    attach_from(approval, &intent, &evidence);
}

/// Add the offers of a row that leaves out what it filed, as a queue list row does.
pub(crate) fn attach_from(approval: &mut Map<String, Value>, intent: &Value, evidence: &Value) {
    let intent = Some(intent).filter(|filed| filed.is_object());
    let offers = [
        (
            "temporary_mcp_approval",
            temporary_mcp_grant::approval(intent),
        ),
        ("browser_site_deny", browser_site_deny::offer(intent)),
        (
            "local_tool_approval",
            local_tool_grant_op::approval(evidence),
        ),
    ];
    for (key, offer) in offers {
        if let Some(offer) = offer {
            approval.insert(key.to_owned(), offer);
        }
    }
}

#[cfg(test)]
#[path = "daemon_edge_request_offers_tests.rs"]
mod tests;
