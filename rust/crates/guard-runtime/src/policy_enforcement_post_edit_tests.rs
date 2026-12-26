//! A finished edit is judged by its written text, whichever host reports it.

use super::*;

/// A long edit is one the generic walk cannot read in full. Both hosts report
/// it in the same shape, so neither may answer it with a persistence review.
#[test]
fn a_long_structured_edit_does_not_need_a_fresh_approval() {
    let mut effective = policy("warn");
    effective
        .risk_actions
        .insert("persistence".into(), "require-reapproval".into());
    let lines: Vec<String> = (0..60)
        .map(|index| format!("+export const row{index} = {index};"))
        .collect();
    let review = |harness: &str, tool: &str| {
        let mut request = post_request(json!({
            "tool_name": tool, "tool_input": {"file_path": "src/ordinary.ts"},
            "tool_response": {
                "filePath": "src/ordinary.ts",
                "originalFile": "export const value = 1;",
                "oldString": "value = 1", "newString": "value = 2",
                "structuredPatch": [{"lines": lines.clone()}]
            }
        }));
        request.harness = harness.into();
        apply_post_tool_policy(
            &snapshot(effective.clone()),
            &request,
            GuardHookPayloadKindV2::Inline,
            guard_hook_core::review_post_tool(&request),
        )
        .unwrap()
    };
    for harness in ["claude-code", "qoder"] {
        for tool in ["Edit", "Write"] {
            let result = review(harness, tool);
            assert_eq!(result.decision, "allow", "{harness} {tool}");
        }
    }
    // A host whose edit results have not been checked keeps the review.
    assert_eq!(review("zcode", "Edit").decision, "deny");
}
