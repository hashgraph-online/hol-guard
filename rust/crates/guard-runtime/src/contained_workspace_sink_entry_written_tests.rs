//! A script the command writes to the temporary folder and then runs: the
//! write lands on the host, and the script itself runs only in the box.

use super::*;

/// The answers of the daemon for the chain, its write and its rest.
fn serve(fixture: &Fixture, write: Value, rest: Value) {
    answer_each(fixture, move |asked| {
        match (asked.contains("cat >"), asked.contains("python3 ")) {
            (true, true) => Value::Object(chain()),
            (true, false) => write.clone(),
            _ => rest.clone(),
        }
    });
}

fn chain() -> Map<String, Value> {
    let mut chain = receipt();
    chain.insert(
        "reason".to_owned(),
        json!(guard_command::pretool::CONTAINED_WRITTEN_SCRIPT_REASON),
    );
    chain
}

fn allowed() -> Value {
    json!({"decision": "allow", "policy_action": "allow"})
}

fn run(fixture: &Fixture, command: &str) -> Outcome<i32> {
    close(fixture._root.path());
    let arguments = Arguments {
        harness: "omp".to_owned(),
        guard_home: fixture.guard.home.clone(),
        workspace: fixture.workspace.clone(),
        request_file: fixture.scratch.join("request.json"),
        request_sha256: String::new(),
        home: fixture.home.clone(),
    };
    let authority = Authority {
        arguments: &arguments,
        workspace: fixture.workspace.to_str().unwrap().to_owned(),
        diagnosis: Default::default(),
        run_id: None,
    };
    let Value::Object(payload) = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_call_id": "call_fixture",
        "tool_input": {"command": command},
    }) else {
        unreachable!()
    };
    contained(
        &payload,
        &fixture.workspace,
        &authority,
        &chain(),
        &process::Signals::install(),
    )
}

/// The command, the script it writes and a file outside the workspace the
/// script tries to write.
fn command(fixture: &Fixture) -> (String, PathBuf, PathBuf) {
    let script = fixture.scratch.join("made/mark.py");
    let outside = fixture.scratch.join("outside");
    let text = format!(
        "mkdir -p {} && cat > {script} <<'PY'\nopen('ran', 'w').write('in-box\\n')\ntry:\n    open('{}', 'w').write('host')\nexcept OSError:\n    open('refused', 'w').write('refused\\n')\nPY\npython3 {script}",
        script.parent().unwrap().display(),
        outside.display(),
        script = script.display(),
    );
    (text, script, outside)
}

#[test]
fn a_written_script_runs_in_the_box_and_only_there() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new("entry-written", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let (text, script, outside) = command(&fixture);
    serve(&fixture, allowed(), Value::Object(receipt()));
    assert_eq!(run(&fixture, &text), Ok(0));
    assert_eq!(fixture.written("ran"), "in-box\n");
    assert!(!outside.exists(), "the script wrote outside the workspace");
    // On Linux the box has a temporary folder of its own, so the write lands
    // there and goes with it. On macOS it is refused.
    if cfg!(target_os = "macos") {
        assert_eq!(fixture.written("refused"), "refused\n");
    }
    let mode = std::fs::metadata(&script).unwrap().permissions().mode();
    assert_eq!(mode & 0o022, 0, "another account could change the script");
}

#[test]
fn an_unproven_write_writes_nothing() {
    let fixture = Fixture::new("entry-written-unproven", Some("omp"));
    let (text, script, outside) = command(&fixture);
    let review = json!({"decision": "deny", "policy_action": "require-reapproval"});
    serve(&fixture, review, Value::Object(receipt()));
    assert!(run(&fixture, &text).is_err());
    assert!(!script.exists());
    assert!(!outside.exists());
    assert_eq!(fixture.written("ran"), "");
}

/// The file on disk is what the second answer judges, so a denial there ends
/// the run with the script written and never started.
#[test]
fn a_script_denied_once_it_is_written_does_not_run() {
    let fixture = Fixture::new("entry-written-denied", Some("omp"));
    let (text, script, outside) = command(&fixture);
    serve(
        &fixture,
        allowed(),
        json!({"decision": "deny", "policy_action": "block"}),
    );
    let refused = run(&fixture, &text).unwrap_err();
    assert!(
        refused.message.contains("The script was written first"),
        "{}",
        refused.message
    );
    assert!(script.exists());
    assert!(!outside.exists());
    assert_eq!(fixture.written("ran"), "");
}
