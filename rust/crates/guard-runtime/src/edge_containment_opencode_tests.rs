//! OpenCode's route into the box, kept apart from the shared edge cases.
use std::path::Path;

use serde_json::{json, Value};

use super::super::{rewrite, KEPT, ROUTED};
use super::{argument_after, envelope, no_native};
use crate::codex_hook_bridge::contain::discard;

/// OpenCode runs the original command unless Guard's plugin rewrites it, so
/// the edge routes only a call the plugin marks as one it rewrites. The
/// response is the one the edge renders for OpenCode, not a fixture, so a
/// render that drops the receipt fails here.
#[test]
fn an_opencode_call_is_routed_only_when_its_plugin_rewrites_it() {
    let workspace = tempfile::tempdir().expect("workspace");
    let resolved = std::fs::canonicalize(workspace.path()).expect("resolved workspace");
    let verdict = json!({
        "schema": "guard-pre-tool-result.v1",
        "authority": "rust",
        "decision": "deny",
        "minimum_action": "sandbox-required",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "reason": "protected",
        "command_extensions": {
            "binding": {"uncertainty_count": 0, "observations_digest": "sha256:fixture"},
            "evaluation_error": null,
            "observations": [],
            "permission_observations": [],
        },
    });
    let rendered = Value::Object(guard_command::hook_responses::pre_tool(
        "opencode",
        verdict.as_object().expect("verdict"),
    ));
    for (marked, expected) in [(false, KEPT), (true, ROUTED)] {
        let mut request = envelope(&resolved, true);
        request.harness = "opencode".to_owned();
        request.raw_payload["tool_name"] = json!("bash");
        if marked {
            request.raw_payload["guard_applies_updated_input"] = json!(true);
        }
        let mut response = Some(rendered.clone());

        let answer = rewrite(
            &request,
            "opencode",
            "sink",
            &verdict,
            false,
            &mut response,
            no_native,
        );

        assert_eq!(answer, Some(expected), "marked={marked}");
        let response = response.expect("a response");
        if !marked {
            assert_eq!(response, rendered);
            continue;
        }
        assert_eq!(response["reason_code"], "native_contained_execution_routed");
        let command = response["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .expect("command is text");
        let argv = crate::mcp_proxy_shlex::split(command).expect("the sink command is quoted");
        assert_eq!(argument_after(&argv, "--harness"), "opencode");
        discard(Path::new(argument_after(&argv, "--request-file")));
    }
}
