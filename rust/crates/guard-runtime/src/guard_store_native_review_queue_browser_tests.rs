//! BP-T072: a stored browser row's hook reply names the site and the wait and
//! keeps its approval link, shared profiles included.

use serde_json::{json, Value};

use super::tests::{args, delegate, query};

const URL: &str = "http://127.0.0.1:4781/requests/req1";

fn browser_reply(profile: &str) -> Value {
    json!({
        "request_id": "req1",
        "row": {
            "request_id": "req1",
            "approval_url": URL,
            "browser_card": {
                "site": {
                    "origin": "https://shop.example",
                    "first_visit_in_task": false,
                    "left_granted_site": false,
                },
                "profile_line": profile,
            },
        },
    })
}

#[test]
fn a_shared_profile_browser_hold_still_names_the_link() {
    for profile in ["shared", "remote-debugging", "unknown", "dedicated"] {
        let reply = delegate(&args(json!({"respond": {"paused_review": {}}})))
            .unwrap()
            .with_response(browser_reply(profile), "/nonexistent/hol-guard");
        let text = reply["response"].to_string();
        assert!(
            text.contains("on `https://shop.example`"),
            "{profile}: {text}"
        );
        assert!(
            text.contains("do not retry the action in a loop"),
            "{profile}: {text}"
        );
        assert!(text.contains(URL), "{profile}: {text}");
    }
}

/// BP-T127: the queue reads the noise session and tool call id from the hook
/// payload, which the envelope carries wire-tagged, so a shown provider review
/// commits its call's count toward the session cap.
#[test]
fn a_queued_review_names_its_noise_session_and_call() {
    let payload = json!({
        "session_id": "sess-1",
        "tool_use_id": "toolu_1",
        "tool_name": "mcp__browser__navigate",
        "tool_input": {"url": "https://shop.example/"},
    });
    let mut call = args(json!({}));
    call.insert("review".to_owned(), query(payload.clone()));
    let delegated = delegate(&call).unwrap();
    let expected = crate::mcp_tool_policy_provider::hook::session_id_of(
        "claude-code",
        payload.as_object().unwrap(),
    );
    assert!(expected.is_some());
    assert_eq!(delegated.shown.0, expected);
    assert_eq!(delegated.shown.1.as_deref(), Some("toolu_1"));
}

/// BP-T177: a provider review the queue files for a hook browser call carries
/// the call's browser intent and the provider that raised it, so allowing it
/// counts as an allow-through of that provider's reason, as on the relay.
#[test]
fn a_queued_provider_review_files_its_intent_and_provider() {
    use crate::mcp_tool_policy_provider::{hook, PROVIDER_REVIEW_SOURCE};
    let payload = json!({
        "session_id": "sess-provider-1",
        "tool_use_id": "toolu_provider_1",
        "tool_name": "mcp__playwright__browser_navigate",
        "tool_input": {"url": "https://docs.example.com/"},
    });
    let session = hook::session_id_of("claude-code", payload.as_object().unwrap()).unwrap();
    let signal = format!("{PROVIDER_REVIEW_SOURCE}:provider.fixture-shield");
    hook::hold_signals_for_test(&session, Some("toolu_provider_1"), vec![signal.clone()]);
    let mut review = query(payload);
    review["exact_token"] = json!("token-1");
    review["once_only_reason"] = Value::Null;
    review["result"]["reason_code"] = json!(PROVIDER_REVIEW_SOURCE);
    let mut call = args(json!({}));
    call.insert("review".to_owned(), review.clone());
    let delegated = delegate(&call).unwrap();
    let request = &delegated.args["request"];
    assert_eq!(request["risk_signals"], json!([signal]));
    let intent = &request["browser_intent"];
    assert_eq!(intent["target_origin"], json!("https://docs.example.com"));
    assert_eq!(intent["mcp_server_name"], json!("playwright"));

    // Another review of the same call names no provider, and a call with no
    // exact-action token files no intent.
    review["result"]["reason_code"] = json!("native_mcp_tool_review");
    review["exact_token"] = Value::Null;
    review["once_only_reason"] = json!("no exact action");
    call.insert("review".to_owned(), review);
    let delegated = delegate(&call).unwrap();
    assert_eq!(delegated.args["request"]["risk_signals"], json!([]));
    assert_eq!(delegated.args["request"]["browser_intent"], Value::Null);
    hook::count_shown(
        Some(&session),
        Some("toolu_provider_1"),
        Some(PROVIDER_REVIEW_SOURCE),
    );
}
