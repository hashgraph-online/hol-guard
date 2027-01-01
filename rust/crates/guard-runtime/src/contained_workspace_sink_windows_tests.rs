//! Which calls the Windows sink takes, and what it does with a bad plan.
use super::*;
use guard_command::contained_entry::UNFINISHED_ENTRY_REASON;

fn receipt(reason: &str) -> Value {
    json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
        "command_binding_digest": "a".repeat(64),
        "reason": reason,
    })
}

fn call(extra: Value) -> Map<String, Value> {
    let mut call = json!({ "command": "node build.js && ls" });
    call.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    call.as_object().unwrap().clone()
}

#[test]
fn only_a_list_boxed_whole_runs_here() {
    let folder = tempfile::tempdir().unwrap();
    let workspace = folder.path().to_str().unwrap();
    let plain = call(json!({}));
    let boxed = receipt(UNFINISHED_ENTRY_REASON);
    assert!(runs(&boxed, &plain, workspace));
    // A list stepped on the live folder keeps Guard's other sink.
    for reason in [
        "",
        "Another reason.",
        guard_command::pretool::CONTAINED_PUBLISH_REASON,
    ] {
        assert!(!runs(&receipt(reason), &plain, workspace), "{reason}");
    }
    assert!(!runs(&boxed, &call(json!({ "cwd": workspace })), workspace));
    assert!(!runs(&boxed, &call(json!({ "command": 3 })), workspace));
    assert!(!runs(&boxed, &plain, &format!("{workspace}\\missing")));
    // A receipt that asks, allows or only watches is not a sandbox receipt.
    for (name, value) in [
        ("policy_action", json!("review")),
        ("policy_action", json!("allow")),
        (
            "required_execution_profile",
            json!("python-eval-readonly-v1"),
        ),
        ("reason_code", json!("another_reason")),
        ("command_binding_digest", json!("")),
        ("observe_mode", json!(true)),
    ] {
        let mut other = boxed.clone();
        other[name] = value;
        assert!(!runs(&other, &plain, workspace), "{name}");
    }
}

/// A check that ran out of time in the hook can finish before the launch.
#[test]
fn a_receipt_that_finished_since_still_runs_in_the_box() {
    let of = |reason: &str| boxed_only(receipt(reason).as_object().unwrap());
    assert_eq!(of(UNFINISHED_ENTRY_REASON), Some(true));
    assert_eq!(of("Another reason."), Some(false));
    assert_eq!(of(guard_command::pretool::CONTAINED_PUBLISH_REASON), None);
    assert_eq!(boxed_only(&Map::new()), None);
}

#[test]
fn the_plan_must_name_the_box() {
    let plan = |argv: Value, seconds: Value| json!({ "value": { "box": { "argv": argv, "timeout_seconds": seconds } } });
    let box_name = crate::windows_box::COMMAND;
    let (argv, seconds) = launch(&plan(
        json!(["guard.exe", box_name, "--digest", "d"]),
        json!(60),
    ))
    .unwrap();
    assert_eq!((argv[0].as_str(), argv.len(), seconds), (box_name, 3, 60));
    for other in [
        plan(json!(["guard.exe", "another-command"]), json!(60)),
        plan(json!([]), json!(60)),
        plan(json!(["guard.exe", box_name, 3]), json!(60)),
        plan(json!(["guard.exe", box_name]), Value::Null),
        json!({ "value": { "steps": [] } }),
        json!({}),
    ] {
        assert_eq!(launch(&other).unwrap_err().message, INVALID_PLAN, "{other}");
    }
    // The planner's own reason reaches the agent as it was given.
    let held = json!({ "reason_code": "workspace_box_unavailable", "message": "No." });
    let failure = launch(&held).unwrap_err();
    assert_eq!(
        (failure.reason.as_str(), failure.exit_code),
        ("workspace_box_unavailable", 126)
    );
}

#[test]
fn a_call_without_its_own_request_runs_nothing() {
    let folder = tempfile::tempdir().unwrap();
    let text = |name: &str| folder.path().join(name).to_str().unwrap().to_owned();
    let arguments: Vec<String> = [
        ("--harness", "claude-code".to_owned()),
        ("--guard-home", text("guard")),
        ("--workspace", folder.path().to_str().unwrap().to_owned()),
        ("--request-file", text("request.json")),
        ("--request-sha256", "0".repeat(64)),
        ("--home", text("home")),
    ]
    .into_iter()
    .flat_map(|(name, value)| [name.to_owned(), value])
    .collect();
    let arguments = Arguments::parse(&arguments).unwrap();
    let signals = process::Signals::install();
    // This process did not start in that folder.
    let failure = sink(&arguments, &signals, &mut Default::default()).unwrap_err();
    assert_eq!(failure.site, Some("request_digest_or_workspace"));
    // In its own folder the request itself is missing.
    let arguments = Arguments {
        workspace: std::env::current_dir().unwrap(),
        ..arguments
    };
    let failure = sink(&arguments, &signals, &mut Default::default()).unwrap_err();
    assert_eq!(failure.site, Some("request_unreadable"));
    assert!(!signals.launched());
}

/// The harness's own command line names the runtime for a boxed list, and
/// Guard's other sink for every other one.
#[test]
fn a_boxed_list_is_handed_to_the_runtime() {
    let folder = tempfile::tempdir().unwrap();
    let workspace = folder.path().to_str().unwrap();
    let routed = |reason: &str, digest: &str| {
        let mut inputs = receipt(reason);
        inputs.as_object_mut().unwrap().extend(
            json!({
                "harness": "claude-code",
                "platform": "windows",
                "bridge": false,
                "receipt_only": false,
                "event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": { "command": "node build.js && ls" },
                "observe_mode": false,
                "workspace": workspace,
                "session_id": "session-1",
                "tool_call_id": "call-1",
                "guard_home": folder.path().join("guard").to_str().unwrap(),
                "home": folder.path().join("home").to_str().unwrap(),
                "sink_command": ["other-sink.exe"],
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        inputs["command_binding_digest"] = json!(digest);
        inputs.as_object_mut().unwrap().remove("reason");
        if !reason.is_empty() {
            inputs["reason"] = json!(reason);
        }
        let inputs = serde_json::from_value(inputs).unwrap();
        let rewritten =
            crate::hook_decision_containment_rewrite::containment_rewrite(&inputs).unwrap();
        let response = rewritten.response.expect("the call is routed");
        let command = response["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .unwrap()
            .to_owned();
        let request = command.split("--request-file ").nth(1).unwrap();
        let request = request.split(" --request-sha256").next().unwrap();
        crate::codex_hook_bridge::contain::discard(Path::new(request.trim_matches('\'')));
        command
    };
    let digest = "a".repeat(64);
    let command = routed(UNFINISHED_ENTRY_REASON, &digest);
    assert!(command.contains(SINK_COMMAND), "{command}");
    assert!(!command.contains("other-sink"), "{command}");
    for (reason, digest) in [
        ("", digest.as_str()),
        ("Another reason.", digest.as_str()),
        // A receipt that binds no evidence is not one the runtime launches.
        (UNFINISHED_ENTRY_REASON, ""),
    ] {
        let command = routed(reason, digest);
        assert!(command.starts_with("other-sink.exe guard "), "{command}");
    }
}
