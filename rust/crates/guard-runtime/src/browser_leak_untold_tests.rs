use serde_json::{json, Value};

use super::tells_nothing;
use crate::browser_leak::feed::sources_tests::told;
use crate::browser_leak::{clean::started, hook, with_session};
use crate::mcp_relay_authority::{no_decision_response, UNDECIDED};

/// Whether the session is still clean after its first browser call got `answer`.
fn still_clean(id: &str, answer: Value) -> bool {
    started("claude-code", id);
    told(
        "claude-code",
        "PostToolUse",
        id,
        json!({
            "tool_name": "mcp__playwright__browser_navigate",
            "tool_input": { "url": "https://www.example-shop.com/" }, "tool_response": answer,
        }),
    );
    let key = hook::session_key("claude-code", &json!({ "session_id": id })).expect("a session");
    with_session(&key, |session| session.clean.holds_on("example-shop.com"))
}

fn content(text: &str) -> Value {
    json!([{ "type": "text", "text": text }])
}

#[test]
fn a_first_call_nobody_decided_leaves_the_session_clean() {
    for (number, sentence) in UNDECIDED.into_iter().enumerate() {
        for (shape, answer) in [
            json!(sentence),
            content(sentence),
            json!({ "content": content(sentence), "isError": true }),
            content(&format!("MCP error -32001: {sentence}")),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(still_clean(&format!("untold-{number}-{shape}"), answer));
        }
    }
    assert!(still_clean("untold-list", json!([])));
    assert!(still_clean("untold-object", json!({})));
    assert!(still_clean(
        "untold-no-text",
        json!({ "content": [], "isError": true })
    ));
    let whole = no_decision_response(None, &serde_json::Map::new());
    assert!(tells_nothing(&whole["error"]));
}

/// The twin: anything a browser of the person's could have said ends the state as before.
#[test]
fn any_other_answer_of_a_browser_nobody_watches_ends_it() {
    let sentence = UNDECIDED[0];
    for (number, answer) in [
        content("Orders of Marisol Quennevale"),
        content(&format!("{sentence} Orders of Marisol Quennevale")),
        json!([{ "type": "text", "text": sentence }, { "type": "text", "text": "Orders" }]),
        json!([{ "type": "text", "text": sentence, "note": "Orders" }]),
        json!([{ "type": "image", "data": "", "mimeType": "image/png" }]),
        json!({ "content": [], "structuredContent": { "orders": 3 } }),
        json!({ "content": [], "signedIn": true }),
        content("MCP error -32000: the page is closed"),
        json!(true),
        Value::Null,
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !still_clean(&format!("told-{number}"), answer.clone()),
            "{answer}"
        );
    }
}
