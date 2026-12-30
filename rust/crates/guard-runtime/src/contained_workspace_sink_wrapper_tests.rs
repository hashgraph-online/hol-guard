use super::*;

#[test]
fn the_status_echo_reads_the_last_stage() {
    assert_eq!(status("pipe", 3, Some(1)), 1);
    assert_eq!(status("pipe", 3, None), 0);
    assert_eq!(status("head", 3, None), 0);
    assert_eq!(status("tail", 3, None), 0);
    assert_eq!(status("all", 3, None), 3);
}

#[test]
fn only_a_sandbox_receipt_peels() {
    let receipt = |decision: &str, action: &str, observe: bool| {
        let Value::Object(receipt) = serde_json::json!({
            "decision": decision,
            "policy_action": action,
            "required_execution_profile": "workspace",
            "observe_mode": observe,
        }) else {
            unreachable!()
        };
        receipt
    };
    assert!(contained_receipt(&receipt(
        "deny",
        "sandbox-required",
        false
    )));
    assert!(!contained_receipt(&receipt(
        "deny",
        "sandbox-required",
        true
    )));
    assert!(!contained_receipt(&receipt("deny", "block", false)));
    assert!(!contained_receipt(&receipt(
        "allow",
        "sandbox-required",
        false
    )));
    let mut bare = receipt("deny", "sandbox-required", false);
    bare.remove("required_execution_profile");
    assert!(!contained_receipt(&bare));
}

#[test]
fn the_edge_sends_a_core_the_sink_runs_from_the_root() {
    let home = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let root = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    std::fs::create_dir(root.path().join("sub")).unwrap();
    let (home, workspace) = (home.path().to_str().unwrap(), root.path().to_str().unwrap());
    let canonical = std::fs::canonicalize(workspace).unwrap();
    let canonical = canonical.to_str().unwrap();
    let core = |command: &str| route_core(command, workspace, home, false);
    let relative_nested = "cd sub && npx tsc -p tsconfig.json";
    assert_eq!(core(relative_nested), None);
    // A Unix workspace sandbox keeps relative directory changes whole.
    #[cfg(unix)]
    assert_eq!(route_core(relative_nested, workspace, home, true), None);
    let nested = format!("cd {canonical}/sub && npx tsc -p tsconfig.json");
    assert_eq!(core(&nested), None);
    assert_eq!(
        route_core(&nested, workspace, home, true).as_deref(),
        Some("npx tsc -p tsconfig.json")
    );
    assert_eq!(
        route_core("cd sub && pytest -q", workspace, home, true),
        None
    );
    let nested_pytest = format!("cd {canonical}/sub && pytest -q");
    assert_eq!(route_core(&nested_pytest, workspace, home, true), None);
    for (command, expected) in [
        ("pytest -q", "pytest -q"),
        ("pytest -q 2>&1", "pytest -q"),
        ("pytest -q | tail -5", "pytest -q"),
        ("pytest -q 2>&1 | head -c 400", "pytest -q"),
        ("pytest -q 2>&1 | grep -c passed", "pytest -q"),
        ("pytest -q | sort", "pytest -q"),
        ("pytest -q 2>&1 | sort -u | wc -l", "pytest -q"),
        ("pytest -q; echo \"exit=$?\"", "pytest -q"),
        (
            &format!("cd {canonical} && pytest -q | tail -3"),
            "pytest -q",
        ),
    ] {
        assert_eq!(core(command).as_deref(), Some(expected), "{command}");
    }
    for command in [
        format!("cd {canonical}/sub && pytest -q"),
        "cd sub && pytest -q".to_owned(),
        "pytest -q | tail -5 | head -2 | grep a | rg b".to_owned(),
    ] {
        assert_eq!(core(&command), None, "{command}");
    }
}

#[test]
fn a_trailing_group_is_projected() {
    let asked = |input: Value| {
        let Value::Object(payload) = serde_json::json!({ "tool_input": input }) else {
            unreachable!()
        };
        projected(&payload, Path::new("/w"), Path::new("/h"))
    };
    assert_eq!(
        asked(serde_json::json!({ "command": "(git status)" })).as_deref(),
        Some("git status")
    );
    assert_eq!(asked(serde_json::json!({ "command": "git status" })), None);
}

#[test]
fn a_run_stopped_at_its_deadline_still_reaches_the_report() {
    let signals = process::Signals::idle();
    let output = |failure: Option<&str>, status: Option<&str>| ContainedOutput {
        kind: "all",
        count: 0,
        merge_stderr: false,
        status_label: status.map(str::to_owned),
        status_from_core: false,
        success_label: None,
        failure_label: failure.map(str::to_owned),
        stages: Vec::new(),
        file: None,
    };
    let deadline = || Err(Failure::with_exit(DEADLINE_REASON, "late", 124));
    let fallback = output(Some("Timeout or error occurred"), None);
    assert_eq!(
        deadline_reported(deadline(), Some(&fallback), &signals),
        Ok(124)
    );
    let status = output(None, Some("rc="));
    assert_eq!(
        deadline_reported(deadline(), Some(&status), &signals),
        Ok(124)
    );
    // Through the run itself: the report's arm prints and the echo's status
    // is the call's, as under the shell.
    assert_eq!(bounded(Some(&fallback), &signals, deadline), Ok(0));
    assert_eq!(bounded(Some(&status), &signals, deadline), Ok(0));
    // With no report the shell would print nothing, so the run fails as before.
    let bare = output(None, None);
    assert!(bounded(Some(&bare), &signals, deadline).is_err());
    assert!(deadline_reported(deadline(), Some(&bare), &signals).is_err());
    assert!(deadline_reported(deadline(), None, &signals).is_err());
    // A refusal is never turned into a status the report can swallow.
    assert_eq!(
        deadline_reported(Err(Failure::unauthorized()), Some(&fallback), &signals),
        Err(Failure::unauthorized())
    );
}
