use super::{drain, lane, permission_request, run_as, HOME};
use serde_json::json;

#[test]
fn a_passthrough_permission_request_is_left_to_the_harness() {
    let lane = lane("permission-passthrough", json!({}));
    let passthrough = json!({
        "harness_response": {
            "hookSpecificOutput": { "hookEventName": "PermissionRequest" },
        }
    });
    for harness in ["codex", "copilot", "devin", "zcode"] {
        for payload in [
            permission_request(json!("synthetic")),
            json!({ "hookEventName": "permission_request_v2" }),
            json!({ "hookEventName": "permissionRequest" }),
        ] {
            let result = run_as(&lane, harness, Some(HOME), payload.clone());
            assert_eq!(result["outcome"], "answer", "{harness} {payload}: {result}");
            assert_eq!(result["edge"], passthrough, "{harness} {payload}");
        }
    }
    let copilot = run_as(
        &lane,
        "copilot",
        Some(HOME),
        json!({"hookName": "copilotPermissionRequest"}),
    );
    assert_eq!(copilot["outcome"], "answer");
    assert_eq!(
        copilot["edge"],
        json!({"harness_response": {"hookSpecificOutput": {"hookEventName": "copilotPermissionRequest"}}})
    );
    // The answer carries no decision and records nothing.
    assert_eq!(drain(&lane, None)["records"], json!([]));
}
