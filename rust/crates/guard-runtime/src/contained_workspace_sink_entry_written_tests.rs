//! A stale written-script receipt must not start either half of the chain.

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
    run_with_cwd(fixture, command, None)
}

fn run_with_cwd(fixture: &Fixture, command: &str, cwd: Option<&std::path::Path>) -> Outcome<i32> {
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
    let Value::Object(mut payload) = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_call_id": "call_fixture",
        "tool_input": {"command": command},
    }) else {
        unreachable!()
    };
    if let Some(cwd) = cwd {
        payload
            .get_mut("tool_input")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("cwd".to_owned(), json!(cwd));
    }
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
fn stale_written_receipts_cannot_write_or_launch_even_if_both_halves_are_allowed() {
    let fixture = Fixture::new("entry-written", Some("omp"));
    let (text, script, outside) = command(&fixture);
    serve(&fixture, allowed(), Value::Object(receipt()));
    let refused = run(&fixture, &text).unwrap_err();
    assert!(
        refused.message.contains("nothing ran"),
        "{}",
        refused.message
    );
    assert!(!script.exists());
    assert!(!outside.exists());
    assert_eq!(fixture.written("ran"), "");
    assert_eq!(fixture.written("refused"), "");
}

#[test]
fn a_stale_written_receipt_with_cwd_is_refused_without_asking_again() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let fixture = Fixture::new("entry-written-cwd", Some("omp"));
    let (text, script, outside) = command(&fixture);
    let asks = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&asks);
    answer_each(&fixture, move |_| {
        observed.fetch_add(1, Ordering::SeqCst);
        Value::Object(receipt())
    });
    let refused = run_with_cwd(&fixture, &text, Some(&fixture.workspace)).unwrap_err();
    assert!(
        refused.message.contains("nothing ran"),
        "{}",
        refused.message
    );
    assert_eq!(asks.load(Ordering::SeqCst), 0);
    assert!(!script.exists());
    assert!(!outside.exists());
    assert_eq!(fixture.written("ran"), "");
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

#[test]
fn an_existing_script_is_not_truncated_by_a_stale_receipt() {
    let fixture = Fixture::new("entry-written-denied", Some("omp"));
    let (text, script, outside) = command(&fixture);
    std::fs::create_dir_all(script.parent().unwrap()).unwrap();
    std::fs::write(&script, "print('existing')\n").unwrap();
    serve(
        &fixture,
        allowed(),
        json!({"decision": "deny", "policy_action": "block"}),
    );
    let refused = run(&fixture, &text).unwrap_err();
    assert!(
        refused.message.contains("nothing ran"),
        "{}",
        refused.message
    );
    assert_eq!(
        std::fs::read_to_string(&script).unwrap(),
        "print('existing')\n"
    );
    assert!(!outside.exists());
    assert_eq!(fixture.written("ran"), "");
}
