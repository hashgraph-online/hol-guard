//! A claim that a republish overtook is decided and claimed once more.

use serde_json::{json, Value};

use super::claimed_again;

fn answer(fields: Value) -> Vec<u8> {
    let mut result = json!({"schema": "guard-mcp-relay-decide-result.v1"});
    let object = result.as_object_mut().unwrap();
    object.extend(fields.as_object().unwrap().clone());
    serde_json::to_vec(&result).unwrap()
}

fn refusal(reason: &str) -> Vec<u8> {
    answer(json!({"outcome": "defer", "reason": reason}))
}

fn forward() -> Vec<u8> {
    answer(json!({"outcome": "forward", "ticket": "evidence"}))
}

/// The answer one refused claim ends on, with the rounds the relay sent to reach it.
fn run(
    request: &Value,
    first: Option<Vec<u8>>,
    decision: Option<Vec<u8>>,
    second: Option<Vec<u8>>,
) -> (Option<Vec<u8>>, Vec<String>) {
    let mut sent = Vec::new();
    let answered = claimed_again(
        &mut sent,
        request,
        first,
        |sent: &mut Vec<String>| {
            sent.push("decide".to_owned());
            decision
        },
        |sent, ticket| {
            sent.push(format!("claim {ticket}"));
            second
        },
    );
    (answered, sent)
}

fn plain() -> Value {
    json!({"inline": {"available": false, "answer": null}})
}

fn held() -> Option<Vec<u8>> {
    Some(answer(json!({"outcome": "claim", "ticket": "second"})))
}

#[test]
fn an_overtaken_claim_is_decided_and_claimed_once_more() {
    for code in [
        "mcp_relay_claim_authority_changed",
        "direct_lane_ack_missing",
        "direct_lane_unbound",
        "mcp_relay_saved_policy_republishing",
    ] {
        let (answered, sent) = run(&plain(), Some(refusal(code)), held(), Some(forward()));
        assert_eq!(answered, Some(forward()), "{code}");
        assert_eq!(sent, ["decide", "claim second"], "{code}");
    }
}

#[test]
fn a_second_refusal_is_the_answer() {
    let refused = Some(refusal("mcp_relay_claim_authority_changed"));
    let (answered, sent) = run(&plain(), refused.clone(), held(), refused.clone());
    assert_eq!(answered, refused);
    assert_eq!(sent.len(), 2);
    // A lost second answer may have spent the approval, so it reads as no answer at all.
    assert_eq!(run(&plain(), refused, held(), None).0, None);
}

#[test]
fn any_other_answer_is_never_repeated() {
    for first in [
        Some(refusal("mcp_relay_claim_declined")),
        Some(refusal("mcp_relay_runtime_superseded")),
        Some(forward()),
        None,
    ] {
        let (answered, sent) = run(&plain(), first.clone(), held(), Some(forward()));
        assert_eq!(answered, first);
        assert!(sent.is_empty());
    }
}

#[test]
fn a_prompt_answer_is_never_used_twice() {
    let request = json!({"inline": {"available": true, "answer": {"action": "accept"}}});
    let first = Some(refusal("mcp_relay_claim_authority_changed"));
    let (answered, sent) = run(&request, first.clone(), held(), Some(forward()));
    assert_eq!(answered, first);
    assert!(sent.is_empty());
}

/// Only a decision that again rests on a saved approval forwards the call: one that now blocks is
/// the answer, and one that would ask or forward on its own leaves the refusal standing.
#[test]
fn the_new_decision_is_not_widened() {
    let first = Some(refusal("mcp_relay_claim_authority_changed"));
    let block = answer(json!({"outcome": "block", "message": "Stopped", "data": {"a": 1}}));
    let (answered, sent) = run(
        &plain(),
        first.clone(),
        Some(block.clone()),
        Some(forward()),
    );
    assert_eq!(answered, Some(block));
    assert_eq!(sent, ["decide"]);
    for decision in [
        Some(answer(json!({"outcome": "elicit", "params": {}}))),
        Some(refusal("direct_lane_unbound")),
        None,
    ] {
        let (answered, sent) = run(&plain(), first.clone(), decision, Some(forward()));
        assert_eq!(answered, first);
        assert_eq!(sent, ["decide"]);
    }
}
