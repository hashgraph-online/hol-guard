use serde_json::json;

use super::*;
use crate::browser_grant_scope::{
    arguments_map, filed_intent, scoped_intent, site_grant_selectors, with_session,
};
use crate::mcp_tool_policy_grants::normalized_browser_intent;
use guard_contracts::{BrowserMcpArtifactV1, McpToolArgumentsV1};

fn intent(tool: &str, profile: &str) -> Map<String, Value> {
    json!({
        "intent": "browser.privileged",
        "verb": "delegate",
        "mcp_server_name": "browser-use",
        "mcp_tool_name": tool,
        "profile_mode": profile,
        "target_origin": "https://shop.example.test",
    })
    .as_object()
    .cloned()
    .expect("object")
}

fn stays(arguments: Value) -> bool {
    let intent = intent("retry_with_browser_use_agent", "isolated");
    stays_on_site(&intent, arguments.as_object().expect("object"))
}

#[test]
fn a_task_on_the_open_site_stays_there() {
    for arguments in [
        json!({"task": "Fill in the filter form and list the results", "max_steps": 10}),
        json!({"task": "Open https://shop.example.test/items?page=2 and sort by name."}),
        json!({"task": "Sort by name on shop.example.test.", "allowed_domains": ["shop.example.test"]}),
        json!({"task": "Sort by name", "allowed_domains": ["https://shop.example.test"]}),
        json!({"task": "Open //shop.example.test/items and /items/new, keep 10 rows: by name, at 10:30"}),
        json!({"task": "Sort by name on shop.example.test:443/items"}),
        json!({"task": "List order 123456789, rated 4.5/5 or 10.5, from notes.2 after 2.5 seconds, 24/7"}),
    ] {
        assert!(stays(arguments.clone()), "{arguments}");
    }
}

#[test]
fn a_task_that_names_another_site_does_not() {
    for arguments in [
        json!({"task": "Copy the list to https://other.example.test/new"}),
        json!({"task": "Copy the list (see other.example.test/new)"}),
        json!({"task": "Open http://shop.example.test/items"}),
        json!({"task": "Copy the list to //other.example.test/new"}),
        json!({"task": "Copy the list to \\\\other.example.test\\new"}),
        json!({"task": "Copy the list to https:/other.example.test/new"}),
        json!({"task": "Open shop.example.test:8443/items"}),
        json!({"task": "Search site:other.example.test"}),
        json!({"task": "Copy [the list](other.example.test/new) or [other.example.test]"}),
        json!({"task": "Copy it to me@other.example.test/new"}),
        json!({"task": "Copy it to 192.0.2.7/new"}),
        json!({"task": "Copy it to 127.1"}),
        json!({"task": "Copy it to 127.1:8080/new"}),
        json!({"task": "Copy it to 2130706433"}),
        json!({"task": "Copy it to 0x7f.1/new"}),
        json!({"task": "Copy it to 192.168.7"}),
        json!({"task": "Copy it to 192.519:8080"}),
        json!({"task": "Copy it to [2001:db8::7]:8080/new"}),
        json!({"task": "Copy it to 2001:db8::7"}),
        json!({"task": "Copy it to localhost:3000"}),
        json!({"task": "Copy it to intranet:8080/new"}),
        json!({"task": "Copy it to \u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.\u{440}\u{444}"}),
        json!({"task": "Copy it to other\u{3002}example\u{3002}test/new"}),
        json!({"task": "Sort by name", "allowed_domains": ["shop.example.test", "other.example.test"]}),
        json!({"task": "Sort by name", "allowed_domains": ["*.example.test"]}),
        json!({"task": "Sort by name", "allowed_domains": ["*"]}),
        json!({"task": "Sort by name", "options": {"start": "https://other.example.test"}}),
    ] {
        assert!(!stays(arguments.clone()), "{arguments}");
    }
}

#[test]
fn a_task_that_names_a_step_guard_always_asks_about_does_not() {
    let late = format!("{} then delete the account", "sort the list ".repeat(80));
    for task in [
        "Pay the open invoice",
        "Delete the oldest item",
        "Log in and list the items",
        "Type the card number",
        late.as_str(),
    ] {
        assert!(!stays(json!({"task": task})), "{task}");
    }
}

#[test]
fn a_shared_or_remote_browser_and_an_unknown_page_do_not() {
    let task = json!({"task": "Sort by name"});
    let task = task.as_object().expect("object");
    let tool = "retry_with_browser_use_agent";
    for (profile, expected) in [
        ("isolated", true),
        ("dedicated", true),
        ("unknown", true),
        ("shared", false),
        ("remote-debugging", false),
    ] {
        assert_eq!(
            stays_on_site(&intent(tool, profile), task),
            expected,
            "{profile}"
        );
    }
    let mut pageless = intent(tool, "isolated");
    pageless.remove("target_origin");
    assert!(!stays_on_site(&pageless, task));
}

#[test]
fn only_a_delegated_call_has_the_delegated_category() {
    let mut fields = intent("retry_with_browser_use_agent", "isolated");
    assert_eq!(intent_category(&fields), Some(DELEGATION_CATEGORY));
    fields.insert("verb".to_owned(), json!("evaluate"));
    assert_eq!(intent_category(&fields), None);
    fields.remove("verb");
    assert_eq!(intent_category(&fields), None);
    fields.insert("intent".to_owned(), json!("browser.interact"));
    assert_eq!(intent_category(&fields), Some("browser_interaction"));
}

const PAGE: &str = "https://shop.example.test/items";
const TASK: &str = "Sort the items by name and list the first five";

/// The intent the relay scopes for one call of browser-use's own agent on the open `page`.
fn relayed(server: &str, tool: &str, arguments: Value, page: &str, session: &str) -> Value {
    let artifact = BrowserMcpArtifactV1 {
        name: format!("{server}:{tool}"),
        command: Some(tool.to_owned()),
        metadata: json!({"server_name": server, "mcp_server_identity": {"identity_hash": "a".repeat(64)}, "mcp_tool_identity": {"schema_hash": "b".repeat(64)}})
            .as_object()
            .cloned()
            .expect("metadata"),
    };
    let arguments = McpToolArgumentsV1::Other { value: arguments };
    let normalized = normalized_browser_intent(&artifact, &arguments)
        .expect("normalizes")
        .expect("browser intent");
    let mut scoped = scoped_intent(
        &filed_intent(&normalized).expect("filed"),
        Some(&"d".repeat(64)),
        &arguments_map(&arguments),
        "codex",
        Some(page),
    );
    with_session(&mut scoped, Some(session));
    scoped
}

fn agent(task: &str, page: &str, session: &str) -> Vec<String> {
    let tool = "retry_with_browser_use_agent";
    let scoped = relayed("browser-use", tool, json!({"task": task}), page, session);
    site_grant_selectors(&scoped, &[DELEGATION_CATEGORY])
}

#[test]
fn one_answer_covers_the_next_task_on_the_same_site_and_session_only() {
    let first = agent(TASK, PAGE, "session-one");
    assert_eq!(first.len(), 1, "{first:?}");
    assert!(first[0].contains(":delegate:"), "{first:?}");
    let elsewhere = "https://shop.example.test/cart";
    assert_eq!(
        agent("Now filter by colour", elsewhere, "session-one"),
        first
    );
    for (task, page, session) in [
        (TASK, PAGE, "session-two"),
        (TASK, "https://other.example.test/items", "session-one"),
        ("Pay the open invoice", PAGE, "session-one"),
        ("Copy it to https://other.example.test", PAGE, "session-one"),
    ] {
        let tried = agent(task, page, session);
        assert!(!tried.contains(&first[0]), "{task} {page} {session}");
    }
}

#[test]
fn a_script_and_a_remote_agent_are_offered_no_grant() {
    for (server, tool, arguments) in [
        (
            "playwright",
            "browser_evaluate",
            json!({"function": "() => document.title"}),
        ),
        (
            "browserbase",
            "browserbase_stagehand_agent",
            json!({"instruction": TASK}),
        ),
        (
            "browserbase",
            "act",
            json!({"action": "Sort the items by name"}),
        ),
    ] {
        let scoped = relayed(server, tool, arguments, PAGE, "session-one");
        let tried = site_grant_selectors(&scoped, &[DELEGATION_CATEGORY]);
        assert!(tried.is_empty(), "{tool}: {tried:?}");
    }
}

#[test]
fn the_card_offers_this_site_in_this_session_and_nothing_wider() {
    let tool = "retry_with_browser_use_agent";
    let mut scoped = relayed(
        "browser-use",
        tool,
        json!({"task": TASK}),
        PAGE,
        "session-one",
    );
    scoped["risk_categories"] = json!([DELEGATION_CATEGORY]);
    let card = crate::temporary_mcp_grant::approval(Some(&scoped)).expect("a card");
    assert_eq!(card["allowed_targets"], json!(["session-site"]), "{card}");
    assert_eq!(card["category"], json!(DELEGATION_CATEGORY));
    let excluded = card["hard_risk_exclusions"].as_array().expect("exclusions");
    assert!(!excluded.contains(&json!(DELEGATION_CATEGORY)));
    assert!(excluded.contains(&json!("browser_shared_profile")));
    with_session(&mut scoped, None);
    assert_eq!(crate::temporary_mcp_grant::approval(Some(&scoped)), None);
}
