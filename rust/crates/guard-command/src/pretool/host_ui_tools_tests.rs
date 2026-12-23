use super::*;

#[test]
fn the_built_in_claude_code_profile_parses_and_lists_the_turn_tools() {
    assert!(parse(CLAUDE_CODE, "claude-code").is_some());
    assert_eq!(
        declared("claude-code", "ccd_turn", "wrap_up"),
        Some("wrap_up")
    );
    assert_eq!(
        declared("claude-code", "ccd_turn", "update_plan"),
        Some("update_plan")
    );
    assert_eq!(
        declared("claude-code", "ccd_session", "mark_chapter"),
        Some("mark_chapter")
    );
}

#[test]
fn unlisted_tools_servers_and_harnesses_are_not_declared() {
    assert_eq!(declared("claude-code", "terminal", "run_in_terminal"), None);
    assert_eq!(declared("claude-code", "ccd_turn", "Wrap_up"), None);
    assert_eq!(declared("claude-code", "other", "wrap_up"), None);
    assert_eq!(declared("codex", "ccd_turn", "wrap_up"), None);
}

#[test]
fn a_profile_that_fails_its_bounds_or_names_another_harness_admits_nothing() {
    assert!(parse(CLAUDE_CODE, "codex").is_none());
    assert!(parse("{", "claude-code").is_none());
    let mut value: serde_json::Value = serde_json::from_str(CLAUDE_CODE).expect("profile");
    value["hostUiTools"][0]["tools"] = serde_json::json!([]);
    assert!(parse(&value.to_string(), "claude-code").is_none());
    value["hostUiTools"][0]["tools"] = serde_json::json!(["wrap_up", "wrap_up"]);
    assert!(parse(&value.to_string(), "claude-code").is_none());
    value["hostUiTools"][0]["tools"] = serde_json::json!(["Wrap Up"]);
    assert!(parse(&value.to_string(), "claude-code").is_none());
    value["hostUiTools"][0]["tools"] = serde_json::json!(["wrap_up"]);
    value["hostUiTools"][0]["source"] = serde_json::json!("stdio");
    assert!(parse(&value.to_string(), "claude-code").is_none());
    value["hostUiTools"][0]["source"] = serde_json::json!("sdk");
    value["hostUiTools"][0]["command"] = serde_json::json!("node server.js");
    assert!(parse(&value.to_string(), "claude-code").is_none());
}
