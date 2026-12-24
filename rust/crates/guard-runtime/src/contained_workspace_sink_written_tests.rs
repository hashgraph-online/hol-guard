use super::*;
use serde_json::json;

fn object(value: Value) -> Map<String, Value> {
    let Value::Object(object) = value else {
        unreachable!()
    };
    object
}

/// The steps that fail before the resident is asked anything.
#[test]
fn a_chain_the_sink_cannot_split_or_prove_again_writes_nothing() {
    let root = tempfile::Builder::new()
        .prefix("written-")
        .tempdir_in("/tmp")
        .unwrap();
    let workspace = std::fs::canonicalize(root.path()).unwrap();
    let home = workspace.join("home");
    std::fs::create_dir(&home).unwrap();
    let arguments = Arguments {
        harness: "codex".to_owned(),
        guard_home: workspace.join("guard"),
        workspace: workspace.clone(),
        request_file: workspace.join("request.json"),
        request_sha256: String::new(),
        home,
    };
    let authority = Authority {
        arguments: &arguments,
        workspace: path_text(&workspace).unwrap(),
        diagnosis: Default::default(),
        run_id: None,
    };
    let signals = process::Signals::idle();
    let first = object(json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": WORKSPACE_REASON,
        "required_execution_profile": WORKSPACE_PROFILE,
        "reason": guard_command::pretool::CONTAINED_WRITTEN_SCRIPT_REASON,
        "command_binding_digest": "a1",
    }));
    let failure = |input: Value| {
        let payload = object(json!({ "tool_input": input }));
        run(&payload, &workspace, &authority, &first, &signals)
            .unwrap_err()
            .message
    };
    assert_eq!(failure(json!({ "command": "pytest" })), UNSPLIT);
    assert_eq!(failure(json!({})), "Invalid workspace sandbox request.");
    // No resident answers here, so the chain cannot be proven again.
    let script = root.path().join("s.py").display().to_string();
    let command = format!("cat > {script} <<'PY'\nprint(1)\nPY\npython3 {script}");
    assert_eq!(
        failure(json!({ "command": command })),
        "The command evidence changed before launch."
    );
    assert!(!root.path().join("s.py").exists());
}

/// A command that timed out, or ran and then failed to hand its changes back,
/// may have done part of its work, so nothing suggests running it again.
#[test]
fn only_a_refusal_before_the_launch_suggests_a_retry() {
    let rest = "python3 /tmp/own/s.py";
    let said = |failure| after_the_write(failure, rest).message;
    let refused = said(Failure::unauthorized_at("written_chain_authorize"));
    assert!(refused.contains("written first") && refused.contains(rest));
    for failure in [
        Failure::invalid("The command ran, but its changes were not kept."),
        Failure::with_exit("pytest_restricted_timeout", "It ran out of time.", 124),
    ] {
        let message = said(failure);
        assert!(message.contains("written first"), "{message}");
        assert!(!message.contains(rest), "{message}");
    }
}
