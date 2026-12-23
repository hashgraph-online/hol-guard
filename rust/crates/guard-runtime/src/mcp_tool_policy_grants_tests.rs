use super::*;

const STEP: &str = "browser_high_stakes_step";

fn filed(step_kind: Option<&str>) -> Value {
    let mut intent = json!({
        "version": 1,
        "intent": "browser.interact",
        "operation": "browser_click",
        "target_url": "https://repo.example.test/settings",
        "target_origin": "https://repo.example.test",
        "target_domain": "repo.example.test",
        "target_path_prefix": "/settings",
        "method": "interact",
        "profile_mode": "isolated",
        "mcp_server_name": "playwright",
        "mcp_server_identity_hash": "server-identity-example",
        "mcp_tool_name": "browser_click",
        "mcp_tool_identity_hash": "tool-identity-example",
        "mcp_schema_hash": "schema-example",
        "sensitive_surface_flags": [],
        "volatile_fields_dropped": [],
    });
    if let Some(step) = step_kind {
        intent["step_kind"] = json!(step);
    }
    intent
}

fn lookup(step_kind: Option<&str>) -> Option<String> {
    let intent: BrowserAutomationIntentV1 =
        serde_json::from_value(filed(step_kind)).expect("intent");
    exact_match_context(Some(&intent))
}

fn saved(step_kind: Option<&str>) -> Option<String> {
    let mut stored = filed(step_kind);
    let stored = stored.as_object_mut().expect("object");
    for unread in [
        "version",
        "target_url",
        "target_domain",
        "method",
        "mcp_server_name",
        "mcp_tool_name",
        "volatile_fields_dropped",
    ] {
        stored.remove(unread);
    }
    let intent: ApprovalResolutionPlanBrowserIntentV1 =
        serde_json::from_value(Value::Object(stored.clone())).expect("stored intent");
    saved_browser_context(&intent)
}

/// BPN-T043: no site, category or server grant covers a high-stakes step.
#[test]
fn a_grant_never_covers_a_high_stakes_step() {
    assert!(risks_allow_grant(
        "browser_interaction",
        &["browser_interaction"]
    ));
    assert!(!risks_allow_grant(
        "browser_interaction",
        &["browser_interaction", STEP]
    ));
    let intent: BrowserAutomationIntentV1 =
        serde_json::from_value(filed(Some("delete"))).expect("intent");
    let risks = ["browser_interaction".to_owned(), STEP.to_owned()];
    assert!(grant_selectors(Some(&intent), &risks, "artifact", "hash").is_empty());
}

/// BPN-T043: Always allow on a high-stakes step is bound to the step kind, on the lookup and the
/// save side alike. A call with no step keeps the context it had before, so earlier saved
/// approvals still match.
#[test]
fn always_allow_binds_the_step_kind() {
    let plain = lookup(None).expect("plain");
    assert!(!plain.contains("step_kind"));
    let delete = lookup(Some("delete")).expect("delete");
    let pay = lookup(Some("pay")).expect("pay");
    assert!(delete.contains("\"step_kind\"") && delete.contains("\"delete\""));
    assert_ne!(delete, plain);
    assert_ne!(delete, pay);
    let saved_plain = saved(None).expect("saved plain");
    assert!(!saved_plain.contains("step_kind"));
    let saved_delete = saved(Some("delete")).expect("saved delete");
    assert!(saved_delete.contains("\"step_kind\"") && saved_delete.contains("\"delete\""));
    assert_ne!(saved_delete, saved(Some("pay")).expect("saved pay"));
    // The saved key is the key the lookup reads.
    assert_eq!(saved_plain, plain);
    assert_eq!(saved_delete, delete);
}

/// BPN-T075: typing a secret is never covered by a grant, and an Always allow on it is bound to
/// that kind of secret. An earlier answer for plain typing does not match it.
#[test]
fn a_typed_secret_has_its_own_always_allow_and_no_grant() {
    assert!(!risks_allow_grant(
        "browser_interaction",
        &["browser_interaction", "browser_typed_secret"]
    ));
    let context = |secret: Option<&str>| {
        let mut intent = filed(None);
        if let Some(kind) = secret {
            intent["secret_kind"] = json!(kind);
        }
        let read: BrowserAutomationIntentV1 =
            serde_json::from_value(intent.clone()).expect("intent");
        let stored = intent.as_object_mut().expect("object");
        for unread in [
            "version",
            "target_url",
            "target_domain",
            "method",
            "mcp_server_name",
            "mcp_tool_name",
            "volatile_fields_dropped",
        ] {
            stored.remove(unread);
        }
        let stored: ApprovalResolutionPlanBrowserIntentV1 =
            serde_json::from_value(intent).expect("stored intent");
        let looked_up = exact_match_context(Some(&read)).expect("lookup context");
        let saved = saved_browser_context(&stored).expect("saved context");
        assert_eq!(
            serde_json::from_str::<Value>(&looked_up).expect("lookup json"),
            serde_json::from_str::<Value>(&saved).expect("saved json"),
        );
        looked_up
    };
    let plain = context(None);
    assert!(!plain.contains("secret_kind"));
    let password = context(Some("password"));
    let code = context(Some("one_time_code"));
    assert!(plain != password && password != code && plain != code);
}
