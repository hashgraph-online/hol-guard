//! High-stakes step kinds, the browser place and session site lists (BPN-T032). Every addition
//! is optional: an action without them decodes and serializes exactly as before.

use guard_contracts::*;
use serde_json::{json, Value};

fn action_without_additions() -> Value {
    json!({
        "version": 2,
        "driver": {
            "id": "driver.example-browser",
            "kind": "mcp",
            "identity_hash": null,
            "trust_class": "first-party"
        },
        "session": {
            "harness": "example-harness",
            "session_ref_digest": null,
            "profile_mode": "isolated"
        },
        "intent": "browser.interact",
        "operation": "browser_click",
        "verb": "click",
        "target": {
            "origin": "https://shop.example.test",
            "site_group": "example.test",
            "path_prefix": "/checkout",
            "is_loopback": false,
            "is_guard_origin": false,
            "url_redacted": "https://shop.example.test/checkout"
        },
        "element": null,
        "input": null,
        "sensitive_surface_flags": [],
        "cdp": null,
        "volatile_fields_dropped": []
    })
}

fn with_additions() -> Value {
    let mut action = action_without_additions();
    action["session"]["place"] = json!("provider");
    action["session"]["read_sites"] = json!(["example.test", "docs.example.test"]);
    action["session"]["act_sites"] = json!(["example.test"]);
    action["step_kind"] = json!("pay");
    action
}

#[test]
fn an_action_without_the_additions_is_unchanged() {
    let stored = action_without_additions();
    let action: BrowserActionV2 = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(action.step_kind, None);
    assert_eq!(action.session.place, None);
    assert!(action.session.read_sites.is_empty() && action.session.act_sites.is_empty());
    assert_eq!(serde_json::to_value(&action).unwrap(), stored);
    assert_eq!(action.validate_shape(), Ok(()));
}

#[test]
fn the_additions_round_trip() {
    let sent = with_additions();
    let action: BrowserActionV2 = serde_json::from_value(sent.clone()).unwrap();
    assert_eq!(action.step_kind, Some(BrowserStepKindV1::Pay));
    assert_eq!(action.session.place, Some(BrowserPlaceV1::Provider));
    assert_eq!(serde_json::to_value(&action).unwrap(), sent);
    assert_eq!(action.validate_shape(), Ok(()));
}

#[test]
fn step_kinds_and_places_have_fixed_wire_names() {
    let kinds = [
        (BrowserStepKindV1::Pay, "pay"),
        (BrowserStepKindV1::Delete, "delete"),
        (BrowserStepKindV1::Send, "send"),
        (BrowserStepKindV1::SignIn, "sign_in"),
        (BrowserStepKindV1::GrantAccess, "grant_access"),
        (BrowserStepKindV1::SecuritySetting, "security_setting"),
        (BrowserStepKindV1::Install, "install"),
    ];
    for (kind, name) in kinds {
        assert_eq!(serde_json::to_value(kind).unwrap(), json!(name));
    }
    for (place, name) in [
        (BrowserPlaceV1::ThisComputer, "this_computer"),
        (BrowserPlaceV1::Provider, "provider"),
    ] {
        assert_eq!(serde_json::to_value(place).unwrap(), json!(name));
    }
    let mut action = action_without_additions();
    action["step_kind"] = json!("buy_now");
    assert!(serde_json::from_value::<BrowserActionV2>(action).is_err());
}

#[test]
fn the_new_verbs_have_fixed_wire_names() {
    let verbs = [
        (BrowserVerbV1::ExtensionManage, "extension_manage"),
        (BrowserVerbV1::ProfileManage, "profile_manage"),
        (BrowserVerbV1::AuthenticatorManage, "authenticator_manage"),
        (BrowserVerbV1::AppInstall, "app_install"),
        (BrowserVerbV1::Record, "record"),
        (BrowserVerbV1::Emulate, "emulate"),
        (BrowserVerbV1::Delegate, "delegate"),
        (BrowserVerbV1::DelegateRead, "delegate_read"),
    ];
    for (verb, name) in verbs {
        assert_eq!(serde_json::to_value(verb).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<BrowserVerbV1>(json!(name)).unwrap(),
            verb
        );
    }
}

#[test]
fn a_session_site_list_names_plain_sites_only() {
    let long = "a".repeat(BROWSER_SESSION_SITE_MAX_BYTES + 1);
    let long_label = format!("{}.example.test", "a".repeat(64));
    for bad in [
        "",
        "Example.test",
        "https://example.test",
        "example.test/path",
        "example.test:8443",
        "user@example.test",
        ".example.test",
        "example.test.",
        "-example.test",
        "shop..example.test",
        "shop.-example.test",
        "shop-.example.test",
        long_label.as_str(),
        long.as_str(),
    ] {
        assert!(!browser_session_site_is_valid(bad), "{bad}");
        for list in ["read_sites", "act_sites"] {
            let mut action = action_without_additions();
            action["session"][list] = json!([bad]);
            let action: BrowserActionV2 = serde_json::from_value(action).unwrap();
            assert_eq!(
                action.validate_shape(),
                Err(BrowserActionShapeErrorV1::SiteListInvalid),
                "{list} {bad}"
            );
        }
    }
    let longest_label = format!("{}.example.test", "a".repeat(63));
    for good in [
        "example.test",
        "shop-1.example.test",
        longest_label.as_str(),
    ] {
        assert!(browser_session_site_is_valid(good), "{good}");
    }
    let repeated = vec!["example.test".to_owned(); 2];
    assert!(!browser_session_sites_are_valid(&repeated));
    let too_many: Vec<String> = (0..=BROWSER_SESSION_SITE_LIST_MAX)
        .map(|index| format!("site{index}.example.test"))
        .collect();
    assert!(!browser_session_sites_are_valid(&too_many));
    assert!(browser_session_sites_are_valid(&too_many[1..]));
}

#[test]
fn the_filed_intent_site_group_is_optional() {
    let filed = json!({
        "version": 1,
        "intent": "browser.navigation",
        "operation": "navigate",
        "target_url": null,
        "target_origin": "https://shop.example.test",
        "target_domain": null,
        "target_path_prefix": null,
        "method": "navigate",
        "profile_mode": "isolated",
        "mcp_server_name": "example-browser",
        "mcp_server_identity_hash": null,
        "mcp_tool_name": "browser_navigate",
        "mcp_tool_identity_hash": null,
        "mcp_schema_hash": null,
        "sensitive_surface_flags": [],
        "volatile_fields_dropped": []
    });
    let intent: BrowserAutomationIntentV1 = serde_json::from_value(filed.clone()).unwrap();
    assert_eq!(intent.site_group, None);
    assert_eq!(serde_json::to_value(&intent).unwrap(), filed);
    let mut grouped = filed;
    grouped["site_group"] = json!("example.test");
    let intent: BrowserAutomationIntentV1 = serde_json::from_value(grouped.clone()).unwrap();
    assert_eq!(intent.site_group.as_deref(), Some("example.test"));
    assert_eq!(serde_json::to_value(&intent).unwrap(), grouped);
}
