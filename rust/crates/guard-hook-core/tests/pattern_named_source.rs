#![cfg(unix)]

use guard_contracts::NativeHookRequestV1;
use guard_hook_core::review_post_tool;
use serde_json::json;
use sha2::{Digest, Sha256};

fn request(root: &std::path::Path, name: &str, output: &str) -> NativeHookRequestV1 {
    NativeHookRequestV1 {
        protocol_version: 1,
        request_id: Some("pattern-named-read".into()),
        harness: "omp".into(),
        event_name: "PostToolUse".into(),
        payload: json!({
            "tool_name": "read", "tool_input": {"path": name},
            "tool_response": output,
            "guard_source_ref": {"version": 1, "kind": "source_file",
                "path": name, "tool_input_path": name,
                "output_sha256": format!("{:x}", Sha256::digest(output.as_bytes())),
                "output_chars": output.chars().count()}
        }),
        cwd: Some(root.to_string_lossy().into()),
        home_dir: root.to_string_lossy().into(),
        guard_home: root.join("guard").to_string_lossy().into(),
        source_ref_external_allowed: true,
        observe_mode: false,
        deadline_budget_ms: Some(750),
    }
}

#[test]
fn a_file_named_with_pattern_characters_is_reviewed_by_its_content() {
    let root = std::env::temp_dir().join(format!("guard-pattern-names-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    for name in ["What to give?.md", "a*b.md", "{name}.md"] {
        let review = |file: &str, output: &str| {
            std::fs::write(root.join(name), file).unwrap();
            review_post_tool(&request(&root, name, output))
        };
        for output in ["tea\n", "1:tea"] {
            let response = review("tea\n", output);
            assert_eq!(response.decision, "allow", "{name}: {response:?}");
        }
        let secret = format!("ghp_{}\n", "A".repeat(36));
        let response = review(&secret, &secret);
        assert_eq!(response.reason_code, "source_secret_match", "{name}");
    }
    std::fs::remove_dir_all(root).unwrap();
}
