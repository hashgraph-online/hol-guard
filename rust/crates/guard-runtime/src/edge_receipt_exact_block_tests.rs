//! The daemon can still replace a shell reply with a saved exact-command
//! denial unless the edge cleared it, so the edge must not spend the staged
//! context note on a reply that may never reach the agent.

use serde_json::json;

use super::*;

fn pre_tool(command: &str) -> (GuardHookEnvelopeV2, GuardHookEdgeResultV2) {
    let envelope = crate::edge::tests::envelope(
        "PreToolUse",
        json!({"tool_name": "Bash", "tool_input": {"command": command}}),
    );
    let bytes = crate::edge::tests::evaluate_isolated(envelope.clone()).unwrap();
    (envelope, serde_json::from_slice(&bytes).unwrap())
}

#[test]
fn a_shell_call_the_edge_did_not_clear_may_still_be_denied_by_the_daemon() {
    let (envelope, mut edge) = pre_tool("pwd");
    for block in [None, Some(true)] {
        edge.exact_command_block = block;
        assert!(daemon_may_deny_exact_command(&envelope, &edge), "{block:?}");
    }
}

#[test]
fn a_shell_call_the_edge_cleared_or_watch_mode_is_not_denied_later() {
    let (mut envelope, mut edge) = pre_tool("pwd");
    edge.exact_command_block = Some(false);
    assert!(!daemon_may_deny_exact_command(&envelope, &edge));
    edge.exact_command_block = None;
    envelope.recording_only = true;
    assert!(!daemon_may_deny_exact_command(&envelope, &edge));
}

#[test]
fn a_copilot_post_tool_shell_reply_hands_the_note_over_but_a_pre_tool_one_waits() {
    let (envelope, mut edge) = pre_tool("pwd");
    edge.harness = "grok".to_owned();
    edge.exact_command_block = None;
    assert!(!may_deliver_handoff(&envelope, &edge));
    // The daemon looks up saved exact-command denials only for PreToolUse,
    // so an allowed Copilot PostToolUse shell reply cannot be swapped later.
    edge.harness = "copilot".to_owned();
    edge.event_name = "PostToolUse".to_owned();
    assert!(daemon_may_deny_exact_command(&envelope, &edge));
    assert!(may_deliver_handoff(&envelope, &edge));
}

#[test]
fn watch_preserves_the_staged_note_on_a_custom_block() {
    let (mut envelope, mut edge) = pre_tool("pwd");
    envelope.recording_only = true;
    edge.harness = "grok".to_owned();
    assert!(may_deliver_handoff(&envelope, &edge));
    edge.local_cli_rule_blocked = Some(true);
    assert!(!may_deliver_handoff(&envelope, &edge));
}
