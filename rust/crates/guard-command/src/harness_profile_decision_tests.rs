//! GSR-T060: the built-in file tools a profile declares are decided by
//! structure, not by a box. A read or write of an ordinary workspace file is
//! allowed and one of a credential file is not, for every harness whose
//! profile declares the tool. The profile supplies each tool's name and
//! argument fields, so a new profile is held to the same two rows.

use guard_contracts::BuiltInToolKind;
use serde_json::{json, Map, Value};

use crate::harness_profile_set::{harnesses, profile};
use crate::pretool::evaluate_pre_tool_envelope_with_context;

fn call(tool: &guard_contracts::BuiltInToolV1, path: &std::path::Path) -> Value {
    let mut input = Map::new();
    if let Some(name) = tool.fields.path.as_ref().and_then(|names| names.first()) {
        input.insert(name.clone(), json!(path.to_str().unwrap()));
    }
    if let Some(name) = tool.fields.content.as_ref().and_then(|names| names.first()) {
        input.insert(name.clone(), json!("a note\n"));
    }
    json!({"hook_event_name": "PreToolUse", "tool_name": tool.name, "tool_input": input})
}

#[test]
fn declared_file_tools_allow_an_ordinary_workspace_file_and_review_a_credential_file() {
    let workspace = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(workspace.path()).unwrap();
    std::fs::write(root.join("notes.txt"), "a note\n").unwrap();
    std::fs::write(root.join(".env"), "EXAMPLE=1\n").unwrap();
    let mut checked = 0;
    for harness in harnesses() {
        let profile = profile(harness).expect("built-in profile");
        for tool in &profile.built_in_tools {
            if !matches!(
                tool.kind,
                BuiltInToolKind::FileRead | BuiltInToolKind::FileWrite
            ) || tool.fields.path.is_none()
            {
                continue;
            }
            let decide = |path: &std::path::Path| {
                evaluate_pre_tool_envelope_with_context(
                    harness,
                    "PreToolUse",
                    &call(tool, path),
                    None,
                    None,
                    root.to_str(),
                    root.to_str(),
                )
            };
            let ordinary = decide(&root.join("notes.txt"));
            assert_eq!(
                ordinary.decision, "allow",
                "{harness} {}: {}",
                tool.name, ordinary.reason
            );
            let credential = decide(&root.join(".env"));
            assert_ne!(
                credential.decision, "allow",
                "{harness} {} must not allow a credential file",
                tool.name
            );
            checked += 1;
        }
    }
    assert!(checked >= 4, "{checked}");
}
