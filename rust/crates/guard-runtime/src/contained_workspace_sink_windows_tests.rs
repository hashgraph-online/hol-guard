//! Which calls the Windows sink takes, and what it does with a bad plan.
use super::*;
use guard_command::contained_entry::UNFINISHED_ENTRY_REASON;

const HOME: &str = r"C:\guard\home";
const OTHER: &str = r"C:\guard\other-sink.exe";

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
fn a_workspace_sandbox_started_in_its_folder_comes_here() {
    let folder = tempfile::tempdir().unwrap();
    let workspace = folder.path().to_str().unwrap();
    let plain = call(json!({}));
    let boxed = receipt(UNFINISHED_ENTRY_REASON);
    // Whether the box runs the list is settled in the sink itself.
    for reason in [UNFINISHED_ENTRY_REASON, "", "Another reason."] {
        assert!(runs(&receipt(reason), &plain, workspace, HOME), "{reason}");
    }
    let publish = receipt(guard_command::pretool::CONTAINED_PUBLISH_REASON);
    assert!(!runs(&publish, &plain, workspace, HOME));
    assert!(!runs(
        &boxed,
        &call(json!({ "cwd": workspace })),
        workspace,
        HOME
    ));
    assert!(!runs(
        &boxed,
        &call(json!({ "command": 3 })),
        workspace,
        HOME
    ));
    assert!(!runs(
        &boxed,
        &plain,
        &format!("{workspace}\\missing"),
        HOME
    ));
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
        assert!(!runs(&other, &plain, workspace, HOME), "{name}");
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
    let failure = sink(&arguments, false, &signals, &mut Default::default()).unwrap_err();
    assert_eq!(failure.site, Some("request_digest_or_workspace"));
    // In its own folder the request itself is missing.
    let arguments = Arguments {
        workspace: std::env::current_dir().unwrap(),
        ..arguments
    };
    let failure = sink(&arguments, false, &signals, &mut Default::default()).unwrap_err();
    assert_eq!(failure.site, Some("request_unreadable"));
    assert!(!signals.launched());
}

/// The command line a routed call gets, and the other sink its snapshot names.
pub(super) fn handed(
    folder: &Path,
    receipt: Value,
    command: &str,
) -> (String, Option<Vec<String>>) {
    let workspace = folder.to_str().unwrap();
    let mut inputs = receipt;
    inputs.as_object_mut().unwrap().extend(
        json!({
            "harness": "claude-code",
            "platform": "windows",
            "bridge": false,
            "receipt_only": false,
            "event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command },
            "observe_mode": false,
            "workspace": workspace,
            "session_id": "session-1",
            "tool_call_id": "call-1",
            "guard_home": folder.join("guard").to_str().unwrap(),
            "home": folder.join("home").to_str().unwrap(),
            "sink_command": [OTHER],
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    let inputs = serde_json::from_value(inputs).unwrap();
    let rewritten = crate::hook_decision_containment_rewrite::containment_rewrite(&inputs).unwrap();
    let response = rewritten.response.expect("the call is routed");
    let line = response["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap()
        .to_owned();
    let request = line.split("--request-file ").nth(1).unwrap();
    let request = request.split(" --request-sha256").next().unwrap();
    let request = Path::new(request.trim_matches('\''));
    let digest = line.split("--request-sha256 ").nth(1).unwrap();
    let claimed = crate::contained_test_request::claim(
        request,
        &digest[..64],
        &std::fs::canonicalize(workspace).unwrap(),
    );
    let (payload, other) = claimed.expect("the sink reads its own snapshot");
    assert_eq!(payload["tool_input"]["command"], json!(command));
    assert!(!request.exists());
    (line, other)
}

/// The harness's own command line names the runtime, and the snapshot names
/// Guard's other sink.
pub(super) fn names_the_runtime((line, other): (String, Option<Vec<String>>)) {
    assert!(line.contains(SINK_COMMAND), "{line}");
    assert!(!line.contains("other-sink"), "{line}");
    let named = [OTHER, "guard", "execute-contained-test"].map(str::to_owned);
    assert_eq!(other.as_deref(), Some(named.as_slice()));
}

/// The harness's own command line names Guard's other sink.
pub(super) fn names_the_other_sink((line, other): (String, Option<Vec<String>>)) {
    assert!(!line.contains(SINK_COMMAND), "{line}");
    assert!(line.contains("guard execute-contained-test"), "{line}");
    assert_eq!(other, None);
}

/// A workspace sandbox is the runtime's, and every other call the other sink's.
#[test]
fn a_workspace_sandbox_is_handed_to_the_runtime() {
    let folder = tempfile::tempdir().unwrap();
    let list = "node build.js && ls";
    for reason in [UNFINISHED_ENTRY_REASON, "", "Another reason."] {
        let mut answer = receipt(reason);
        if reason.is_empty() {
            answer.as_object_mut().unwrap().remove("reason");
        }
        names_the_runtime(handed(folder.path(), answer, list));
    }
    // A receipt that binds no evidence is not one the runtime launches.
    let mut answer = receipt(UNFINISHED_ENTRY_REASON);
    answer["command_binding_digest"] = json!("");
    names_the_other_sink(handed(folder.path(), answer, list));
}

/// The other sink's exit code is the run's, and one that cannot start is a
/// failure that leaves no request behind.
#[test]
fn a_list_handed_on_ends_with_the_other_sinks_code() {
    let folder = tempfile::tempdir().unwrap();
    let arguments = Arguments {
        harness: "claude-code".to_owned(),
        guard_home: folder.path().join("guard"),
        workspace: folder.path().to_owned(),
        request_file: folder.path().join("request.json"),
        request_sha256: "0".repeat(64),
        home: folder.path().join("home"),
    };
    let windows = std::env::var("SystemRoot").unwrap();
    let shell = format!(r"{windows}\System32\WindowsPowerShell\v1.0\powershell.exe");
    let noted = folder.path().join("noted.txt");
    // Everything after `#` is the command this process adds.
    let script = format!(
        "$args; [IO.File]::WriteAllText('{}', 'ran'); exit 7 #",
        noted.display()
    );
    let argv = [shell.as_str(), "-NoProfile", "-Command", &script].map(str::to_owned);
    assert_eq!(
        other::run(&arguments, &call(json!({})), &argv).ok(),
        Some(7)
    );
    assert_eq!(std::fs::read_to_string(&noted).unwrap(), "ran");
    let missing = folder.path().join("missing.exe");
    let argv = [missing.to_str().unwrap().to_owned()];
    let failure = other::run(&arguments, &call(json!({})), &argv).unwrap_err();
    assert_eq!(failure.exit_code, 126);
}
