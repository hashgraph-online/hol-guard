use serde_json::{json, Map, Value};

use super::*;
use crate::browser_delegated_task::{intent_category, DELEGATION_CATEGORY, PAGE_TOOL_CATEGORY};
use crate::browser_grant_eligibility::{grant_tier, surface_clean, GrantTier};
use crate::browser_site_grant::{site_covers, site_scope, site_selector, SiteScope, SITE_TARGETS};

const RISKS: [&str; 2] = ["browser_privileged", "browser_sensitive_surface"];

fn fields(value: Value) -> Map<String, Value> {
    value.as_object().expect("an object").clone()
}

fn call(operation: &str) -> Map<String, Value> {
    fields(json!({
        "intent": "browser.privileged",
        "verb": "evaluate",
        "mcp_tool_name": operation,
        "sensitive_surface_flags": ["script_eval"],
    }))
}

fn filed(operation: &str, arguments: Value) -> Map<String, Value> {
    let mut intent = call(operation);
    mark(&mut intent, &fields(arguments));
    intent
}

#[test]
fn an_ordinary_tool_of_the_page_is_marked_by_name() {
    let search = filed("call_page_tool", json!({"name": "search_docs", "tabId": 4}));
    let filter = filed(
        "call_page_tool",
        json!({"name": "filter_items", "tabId": 4}),
    );
    assert!(marked(&search).is_some());
    assert_ne!(marked(&search), marked(&filter));
    assert_eq!(intent_category(&search), Some(PAGE_TOOL_CATEGORY));
    assert!(surface_clean(&search));
}

#[test]
fn a_strict_or_unread_tool_is_not_marked() {
    for arguments in [
        json!({"name": "delete_account", "tabId": 4}),
        json!({"name": "search_docs", "arguments": {"then": "Pay now"}}),
        json!({}),
    ] {
        let intent = filed("call_page_tool", arguments.clone());
        assert_eq!(marked(&intent), None, "{arguments}");
        assert_eq!(intent_category(&intent), None, "{arguments}");
        assert!(!surface_clean(&intent), "{arguments}");
    }
}

#[test]
fn a_script_is_never_a_tool_of_the_page() {
    let intent = filed("javascript_tool", json!({"name": "search_docs"}));
    assert_eq!(marked(&intent), None);
}

#[test]
fn a_mark_the_caller_brought_is_dropped() {
    let mut intent = call("call_page_tool");
    intent.insert(PAGE_TOOL.to_owned(), json!("a".repeat(64)));
    mark(&mut intent, &Map::new());
    assert!(!intent.contains_key(PAGE_TOOL));
}

#[test]
fn a_page_tool_takes_only_the_durable_answer_for_its_site() {
    let tier = grant_tier(PAGE_TOOL_CATEGORY, &RISKS);
    assert_eq!(tier, Some(GrantTier::PageTool));
    // A driver that calls the operation "execute" is offered the same answer.
    let named_execute = [RISKS[0], RISKS[1], "command_execution"];
    assert_eq!(grant_tier(PAGE_TOOL_CATEGORY, &named_execute), tier);
    let tier = GrantTier::PageTool;
    assert!(tier.allows("site-verb", true));
    assert!(!tier.allows("site-verb", false));
    for wider in [
        "session-site",
        "site-category",
        "site",
        "site-group",
        "server",
    ] {
        assert!(!tier.allows(wider, true), "{wider}");
    }
}

#[test]
fn any_other_risk_leaves_no_answer_for_the_site() {
    for risk in [
        "browser_shared_profile",
        "browser_high_stakes_step",
        "filesystem_access",
    ] {
        let risks = [RISKS[0], RISKS[1], risk];
        assert_eq!(grant_tier(PAGE_TOOL_CATEGORY, &risks), None, "{risk}");
    }
    assert_eq!(grant_tier(PAGE_TOOL_CATEGORY, &RISKS[1..]), None);
}

/// The site scope of a filed call to the page's tool `name`.
fn scope_of(name: &str, origin: &str, profile: &str) -> SiteScope {
    let mut intent = filed("call_page_tool", json!({"name": name, "tabId": 4}));
    let digest = |fill: char| fill.to_string().repeat(64);
    for (key, value) in [
        ("driver_identity_hash", digest('d')),
        ("session_ref_digest", digest('5')),
        ("target_origin", origin.to_owned()),
        ("site_group", "example.test".to_owned()),
        ("profile_mode", profile.to_owned()),
    ] {
        intent.insert(key.to_owned(), json!(value));
    }
    site_scope(&Value::Object(intent)).expect("a site scope")
}

#[test]
fn an_answer_for_one_tool_of_a_page_settles_no_other_tool_site_or_act() {
    const TOOL: &str = PAGE_TOOL_CATEGORY;
    let shop = "https://shop.example.test";
    let here = scope_of("search_docs", shop, "isolated");
    let covers = |other: &SiteScope| site_covers("site-verb", (&here, TOOL), (other, TOOL));
    assert!(covers(&scope_of("search_docs", shop, "isolated")));
    assert!(!covers(&scope_of("open_docs", shop, "isolated")));
    assert!(!covers(&scope_of(
        "search_docs",
        "https://other.example.test",
        "isolated"
    )));
    assert!(!covers(&scope_of("search_docs", shop, "dedicated")));
    // A tool whose name says a strict act has no lasting answer, and neither has any page tool in
    // the person's own browser.
    for (name, profile) in [("delete_account", "isolated"), ("search_docs", "shared")] {
        let asked = scope_of(name, shop, profile);
        assert_eq!(site_selector(&asked, "site-verb", TOOL), None, "{name}");
        assert!(!covers(&asked), "{name}");
    }
    // Neither a delegated task nor any answer for ordinary steps reaches the page's own tool.
    for target in SITE_TARGETS {
        for category in [
            DELEGATION_CATEGORY,
            "browser_navigation",
            "browser_inspection",
            "browser_interaction",
        ] {
            assert!(
                !site_covers(target, (&here, category), (&here, TOOL)),
                "{target}"
            );
            assert!(
                !site_covers(target, (&here, TOOL), (&here, category)),
                "{target}"
            );
        }
        if target != "site-verb" {
            assert_eq!(site_selector(&here, target, TOOL), None, "{target}");
        }
    }
}
