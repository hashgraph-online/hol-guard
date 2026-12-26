//! One relayed command put to the authority as a tool call.

use super::*;

/// Puts one `tools/call` to `authority`. `before` is the page it acts on and `after` the page it
/// leaves the session on once forwarded.
pub(super) fn ask<A: RelayAuthority>(
    authority: &mut A,
    catalog: &RelayCatalog,
    id: u64,
    params: Map<String, Value>,
    before: Option<Value>,
    after: Option<&str>,
) -> RelayDecision {
    let message = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": Value::Object(params.clone()),
    });
    // The resident rebuilds the arguments in the order the call names them, as the MCP relay
    // reads it from the frame; with no order it cannot send a call of two or more arguments.
    let order: Vec<String> = params
        .get("arguments")
        .and_then(Value::as_object)
        .map(|arguments| arguments.keys().cloned().collect())
        .unwrap_or_default();
    authority.page_probed(before.as_ref());
    let mut probed = false;
    loop {
        let verdict = match authority.decide(&message, &params, Some(&order), catalog) {
            ToolCallVerdict::Claim(ticket) => authority.claim(ticket),
            verdict => verdict,
        };
        let decision = match verdict {
            ToolCallVerdict::Forward(ticket) => {
                let mut answered =
                    page_report(after, &[]).unwrap_or_else(|| json!({"result": {"content": []}}));
                answered["jsonrpc"] = json!("2.0");
                answered["id"] = json!(id);
                authority.complete(ticket, answered);
                RelayDecision::Forward
            }
            ToolCallVerdict::Respond(response) => held(&response),
            // One confirmation per command, as one page probe per MCP call: the relay's
            // tracked site is the confirmation, so a second request for one decided nothing.
            ToolCallVerdict::ConfirmPage(_) if !probed && before.is_some() => {
                probed = true;
                authority.page_probed(before.as_ref());
                continue;
            }
            ToolCallVerdict::ConfirmPage(_) | ToolCallVerdict::Claim(_) => hold(HELD),
            ToolCallVerdict::Elicit(_) => hold(NEEDS_APPROVAL),
        };
        authority.settle();
        return decision;
    }
}
