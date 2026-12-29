//! A package manager launch on Windows through the resident operation: the
//! identity, whether it can be reused, and the command it starts.

use serde_json::{json, Value};

use super::*;

const LAUNCHER: &str =
    include_str!("../../guard-command/tests/fixtures/windows_launchers/npx.cmd.txt");

fn answer(mut request: Value) -> Value {
    request["schema"] = json!(CONTEXT_DIGEST_REQUEST_SCHEMA);
    request["request_id"] = json!("windows-launch");
    let bytes = serde_json::to_vec(&request).unwrap();
    let result: Value =
        serde_json::from_slice(&evaluate_context_digest_bytes(&bytes).unwrap()).unwrap();
    assert_eq!(result["status"], json!("ok"), "{result}");
    result
}

#[test]
fn only_a_declared_package_manager_launch_can_be_reused() {
    let tools = std::env::temp_dir().join(format!("launch_op_{}", std::process::id()));
    let scripts = tools.join(r"node_modules\npm\bin");
    std::fs::create_dir_all(&scripts).unwrap();
    std::fs::write(tools.join("npx.cmd"), LAUNCHER).unwrap();
    std::fs::write(tools.join("node.exe"), "MZ node").unwrap();
    std::fs::write(scripts.join("npx-cli.js"), "main()\n").unwrap();
    for (declared, expected) in [(true, true), (false, false)] {
        let search_path = tools.to_string_lossy();
        let identity = answer(json!({
            "kind": "runtime_launch_identity",
            "command": "npx",
            "args": ["example-tool"],
            "structured_command": true,
            "direct_executable": true,
            "search_path": search_path,
            "cwd": search_path,
            "home_dir": null,
            "launch_env": {"PATH": search_path, "USERPROFILE": search_path},
            "package_manager_binding": declared,
        }))["runtime_identity"]
            .clone();
        let projection = answer(json!({
            "kind": "runtime_launch_identity_projection",
            "identity": identity,
            "args": ["example-tool"],
        }));
        assert_eq!(projection["runtime_identity_reusable"], json!(expected));
        let argv = &projection["runtime_resolved_argv"];
        assert_eq!(argv.is_array(), expected, "{argv}");
        if expected {
            assert_eq!(argv.as_array().unwrap().len(), 3);
            assert_eq!(argv[2], json!("example-tool"));
        }
    }
    let _ = std::fs::remove_dir_all(&tools);
}
