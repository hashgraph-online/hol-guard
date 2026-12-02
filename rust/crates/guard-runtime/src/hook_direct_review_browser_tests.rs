use super::*;
use serde_json::json;

/// A Guard home with no store: the intent files no driver identity.
const NO_HOME: &str = "/nonexistent-guard-home";

fn payload(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => unreachable!(),
    }
}

#[test]
fn a_reviewed_browser_call_files_its_intent_and_categories() {
    let hook = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__playwright__browser_type",
        "tool_input": {"element": "Search the docs", "ref": "e2", "text": "install"},
    }));
    let intent = browser_intent("claude-code", &hook, NO_HOME).expect("browser intent");
    // A hook names no launch command, so the browser may be the user's own.
    assert_eq!(
        intent["risk_categories"],
        json!(["browser_interaction", "browser_shared_profile"])
    );
    assert_eq!(intent["mcp_server_name"], json!("playwright"));
    // No session in the payload: the intent names none.
    assert!(intent.get("session_ref_digest").is_none());
}

#[test]
fn a_reviewed_navigation_files_its_driver_and_site_as_the_relay_does() {
    let home = tempfile::tempdir().expect("guard home");
    let hook = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__playwright__browser_navigate",
        "tool_input": {"url": "https://docs.example.test/guide/getting-started"},
    }));
    let guard_home = home.path().to_str().expect("utf-8 home");
    let intent = browser_intent("claude-code", &hook, guard_home).expect("browser intent");
    assert_eq!(intent["target_origin"], json!("https://docs.example.test"));
    let hash = intent["driver_identity_hash"]
        .as_str()
        .expect("driver identity");
    let mut unscoped = crate::mcp_proxy_projection::browser_intent(
        hook_browser_mcp_call("claude-code", &Value::Object(hook.clone()))
            .expect("browser call")
            .artifact,
        hook["tool_input"].as_object().expect("arguments"),
    )
    .expect("unscoped intent");
    // A hook call names no launch command, so its server is identified by harness and name.
    assert_eq!(
        unscoped
            .get("mcp_server_identity_hash")
            .and_then(Value::as_str),
        None
    );
    super::with_hook_server_identity(&mut unscoped, "claude-code");
    let relay = crate::browser_grant_scope::driver_identity_hash(home.path(), &unscoped);
    assert_eq!(relay.as_deref(), Some(hash));
    // Scoped as the relay scopes it, so it may also carry the informational external-domain category.
    let risks = intent["risk_categories"]
        .as_array()
        .expect("risk categories");
    assert!(risks.contains(&json!("browser_navigation")), "{risks:?}");
    let storeless = browser_intent("claude-code", &hook, NO_HOME).expect("browser intent");
    assert_eq!(
        storeless["target_origin"],
        json!("https://docs.example.test")
    );
    assert_eq!(storeless.get("driver_identity_hash"), None);
}

#[test]
fn other_calls_file_no_intent() {
    let notes = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__notes__read_page",
        "tool_input": {},
    }));
    assert_eq!(browser_intent("claude-code", &notes, NO_HOME), None);
    let shell = payload(json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
    }));
    assert_eq!(browser_intent("claude-code", &shell, NO_HOME), None);
}
