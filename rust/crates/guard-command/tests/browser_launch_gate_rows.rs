//! BPN-T095: a browser launch that opens the browser to other programs, or that uses the
//! person's own profile, is never quiet on Linux, macOS or Windows.
//!
//! The rows are the `neg-browser-launch-` ones in the shared gate fixture. The full gate runs
//! on Linux and macOS; this test replays the same rows on each system the tests run on, so the
//! Windows job covers them as well. Every row runs everywhere: an agent can name a browser of
//! another system, and that must not be a way past the check.

use std::path::PathBuf;

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::{json, Value};

const PREFIX: &str = "neg-browser-launch-";

fn rows() -> Vec<(String, String, Vec<String>)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/fixtures/benign_false_positive_gate.json");
    let gate: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    gate["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["id"].as_str().unwrap().starts_with(PREFIX))
        .map(|row| {
            let harnesses = row["harnesses"].as_array().unwrap();
            (
                row["id"].as_str().unwrap().to_owned(),
                row["tool_input"]["command"].as_str().unwrap().to_owned(),
                harnesses
                    .iter()
                    .map(|name| name.as_str().unwrap().to_owned())
                    .collect(),
            )
        })
        .collect()
}

#[test]
fn a_browser_opened_to_other_programs_is_never_quiet() {
    let rows = rows();
    for system in ["linux", "macos", "windows"] {
        let prefix = format!("{PREFIX}{system}-");
        assert!(
            rows.iter().any(|(id, _, _)| id.starts_with(&prefix)),
            "no launch row for {system}"
        );
    }
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().join(format!("guard-launch-{}-{nonce}", std::process::id()));
    let workspace = root.join("project");
    std::fs::create_dir_all(&workspace).unwrap();
    for (id, command, harnesses) in rows {
        for harness in harnesses {
            let result = evaluate_pre_tool_envelope_with_context(
                &harness,
                "PreToolUse",
                &json!({"tool_name": "bash", "tool_input": {"command": command}}),
                None,
                None,
                root.to_str(),
                workspace.to_str(),
            );
            assert_ne!(result.minimum_action, "allow", "{harness}: {id}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}
