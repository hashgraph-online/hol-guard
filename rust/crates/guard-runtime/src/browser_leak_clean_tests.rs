use super::*;

fn event(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn is_started(harness: &str, id: &str) -> bool {
    let key = hook::session_key(harness, &json!({ "session_id": id })).unwrap();
    with_session(&key, |session| session.clean.started())
}

#[test]
fn only_a_session_guard_saw_begin_counts() {
    for (id, source) in [
        ("clean-resumed", "resume"),
        ("clean-compacted", "compact"),
        ("clean-cleared", "clear"),
    ] {
        let payload = event(json!({"session_id": id, "source": source}));
        on_lifecycle_event("codex", "SessionStart", &payload);
        assert!(!is_started("codex", id), "{source}");
    }
    let unnamed = event(json!({"session_id": "clean-unnamed"}));
    on_lifecycle_event("codex", "SessionStart", &unnamed);
    assert!(!is_started("codex", "clean-unnamed"));
    let new = event(json!({"session_id": "clean-new", "source": "startup"}));
    on_lifecycle_event("codex", "SessionStart", &new);
    assert!(is_started("codex", "clean-new"));
    started("claude-code", "clean-warm");
    assert!(is_started("claude-code", "clean-warm"));
}

#[test]
fn what_ended_stays_ended_when_the_session_starts_again() {
    let mut clean = CleanState::default();
    clean.start();
    assert!(clean.holds_on("shop.test"));
    clean.end();
    clean.start();
    assert!(!clean.holds_on("shop.test"));
}

#[test]
fn a_saved_sign_in_leaves_only_its_own_site() {
    let mut clean = CleanState::default();
    clean.signed_in("shop.test");
    assert!(clean.holds_on("shop.test"));
    assert!(!clean.holds_on("other.test"));
    clean.signed_in("other.test");
    assert!(!clean.holds_on("shop.test") && !clean.holds_on("other.test"));
}

#[test]
fn a_file_with_secrets_ends_it_and_an_ordinary_one_does_not() {
    let read = |input: Value| reads_a_secret(&json!({"cwd": "/work/shop", "tool_input": input}));
    assert!(read(json!({"file_path": "/work/shop/.env"})));
    assert!(read(json!({"command": "cat ./.env | head"})));
    assert!(read(json!({"command": "x ".repeat(MAX_COMMAND)})));
    assert!(!read(json!({"file_path": "/work/shop/README.md"})));
    assert!(!read(json!({"command": "cargo test --lib"})));
}

#[test]
fn a_fetched_page_of_the_network_ends_it_and_other_pages_do_not() {
    for (number, page, holds) in [
        (0, "https://docs.example.com/plan", true),
        (1, "http://localhost:5173/items", true),
        (2, "https://wiki.example-company.com/plan", false),
    ] {
        let id = format!("clean-fetch-{number}");
        started("claude-code", &id);
        crate::browser_leak::feed::sources_tests::told(
            "claude-code",
            "PostToolUse",
            &id,
            json!({
                "tool_name": "WebFetch", "tool_input": { "url": page, "prompt": "read" },
                "tool_response": { "result": "The plan for the spring" },
            }),
        );
        let key = hook::session_key("claude-code", &json!({ "session_id": id })).unwrap();
        let still = with_session(&key, |session| session.clean.holds_on("other.test"));
        assert_eq!(still, holds, "{page}");
    }
}
