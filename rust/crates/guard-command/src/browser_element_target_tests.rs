use super::*;
use crate::mcp_tool_risk::evaluate_tool_risk;
use guard_contracts::BrowserMcpArtifactV1;
use serde_json::json;

const FILE: &str = "filesystem_access";

fn tool(server: &str, name: &str) -> BrowserMcpArtifactV1 {
    BrowserMcpArtifactV1 {
        name: format!("{server}:{name}"),
        command: Some(name.to_owned()),
        metadata: serde_json::from_value(json!({
            "server_name": server,
            "mcp_tool_identity": {"tool_name": name},
            "tool_schema": {"type": "object", "properties": {
                "element": {"type": "string"},
                "target": {"type": "string"},
            }},
        }))
        .unwrap(),
    }
}

fn adds_file_risk(server: &str, name: &str, arguments: Value) -> bool {
    let categories = evaluate_tool_risk(&tool(server, name), &arguments).unwrap();
    categories.iter().any(|category| category == FILE)
}

#[test]
fn an_element_of_the_page_is_not_a_file() {
    for target in ["e3", "e1204", "f2e15"] {
        let arguments = json!({"element": "Next page", "target": target});
        assert!(!adds_file_risk("playwright", "browser_click", arguments));
        let typed = json!({"element": "Search", "target": target, "text": "blue shoes"});
        assert!(!adds_file_risk("playwright", "browser_type", typed));
    }
    let click = json!({"element": "Next page", "target": "e3"});
    let categories = evaluate_tool_risk(&tool("playwright", "browser_click"), &click).unwrap();
    assert_eq!(categories, ["browser_interaction"]);
}

#[test]
fn any_other_target_keeps_the_file_risk() {
    for target in [
        json!("/srv/data/e3"),
        json!("notes.txt"),
        json!("e3/../notes"),
        json!("e"),
        json!("f2"),
        json!("fe3"),
        json!("E3"),
        json!("e3 "),
        json!("e1234567890"),
        json!(["e3"]),
        json!(3),
    ] {
        let arguments = json!({"element": "Next page", "target": target});
        assert!(adds_file_risk("playwright", "browser_click", arguments));
    }
    // Another file argument in the same call still counts.
    let both = json!({"target": "e3", "paths": ["notes.txt"]});
    assert!(adds_file_risk("playwright", "browser_click", both));
    // So does the same value given to a tool that drives no browser.
    let delete = json!({"target": "e3"});
    assert!(adds_file_risk("storage", "delete_item", delete));
}

#[test]
fn an_element_of_the_page_is_not_a_web_address() {
    assert!(is_element_address("target", "e3"));
    for (key, text) in [
        ("url", "e3"),
        ("target", "https://docs.example.test/e3"),
        ("target", "e3.test"),
    ] {
        assert!(!is_element_address(key, text), "{key} {text}");
    }
    let click = json!({"element": "Delete this repository", "target": "e3"});
    let mut page = tool("playwright", "browser_click");
    page.metadata.insert(
        "browser_current_page_url".to_owned(),
        json!("https://repo.example.test/settings"),
    );
    let facts = crate::browser_mcp_intent::browser_risk_facts(&page, &click).unwrap();
    let step = facts
        .step_kind
        .expect("the click deletes something on the open page");
    assert_eq!(step, guard_contracts::BrowserStepKindV1::Delete);
}
