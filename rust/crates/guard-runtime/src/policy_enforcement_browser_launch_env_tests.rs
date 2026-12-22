//! BPN-T079: a bridge token is recognized by its variable name, and its value is not looked at.

use super::*;
use serde_json::json;

const BRIDGE: &str = "PLAYWRIGHT_MCP_EXTENSION_TOKEN";

fn entry(value: Value) -> Map<String, Value> {
    value.as_object().cloned().expect("entry")
}

fn args(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

#[test]
fn a_bridge_variable_keeps_the_profile_only_beside_the_extension_argument() {
    // The second value is not text at all, which would refuse any variable that is read.
    for value in [json!("${EXAMPLE}"), json!(7)] {
        let declared = entry(json!({"env": {BRIDGE: value}}));
        assert!(keeps_profile(&declared, &[], &args(&["--extension"])));
        assert!(!keeps_profile(&declared, &[], &args(&["--headless"])));
    }
    let passed = entry(json!({"env_vars": [BRIDGE]}));
    assert!(keeps_profile(&passed, &[], &args(&["--extension"])));
    assert!(!keeps_profile(&passed, &[], &args(&[])));
    let relayed = [BRIDGE.to_owned()];
    assert!(keeps_profile(
        &entry(json!({})),
        &relayed,
        &args(&["--extension"])
    ));
    assert!(!keeps_profile(&entry(json!({})), &relayed, &args(&[])));
}

#[test]
fn another_attach_variable_still_loses_the_profile_beside_a_bridge() {
    for env in [
        json!({BRIDGE: "x", "EXAMPLE_CDP_ENDPOINT": "x"}),
        json!({BRIDGE: "x", "EXAMPLE": "$HOME"}),
    ] {
        let declared = entry(json!({"env": env}));
        assert!(!keeps_profile(&declared, &[], &args(&["--extension"])));
    }
}

#[test]
fn only_the_names_of_the_variables_leave_the_entry() {
    let declared = entry(json!({
        "command": "npx",
        "args": ["@playwright/mcp@latest", "--extension"],
        "env": {BRIDGE: "example-value"},
        "env_vars": ["LANG"],
    }));
    assert_eq!(names(&declared), [BRIDGE, "LANG"]);
    assert!(names(&entry(json!({"env": "example-value"}))).is_empty());
}
