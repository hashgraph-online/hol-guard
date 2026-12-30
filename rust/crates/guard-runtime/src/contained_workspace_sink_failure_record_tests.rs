//! No failure the sink returns after its arguments parse ends without a
//! record request: `run_with` is the sink's only exit for a failure.

use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{message_digest, run_with, Delivery, Diagnosis, Failure};
use crate::hook_direct::contained::request::{
    REQUEST_DIRECTORY_PREFIX, REQUEST_FILE_NAME, REQUEST_SCHEMA,
};
use crate::hook_evidence_writer_op::contained_failure::spool;

fn arguments(
    guard_home: &Path,
    workspace: &Path,
    request_file: &Path,
    digest: &str,
) -> Vec<String> {
    [
        ("--harness", "omp".to_owned()),
        ("--guard-home", guard_home.display().to_string()),
        ("--workspace", workspace.display().to_string()),
        ("--request-file", request_file.display().to_string()),
        ("--request-sha256", digest.to_owned()),
        ("--home", guard_home.display().to_string()),
    ]
    .into_iter()
    .flat_map(|(name, value)| [name.to_owned(), value])
    .collect()
}

/// Run the sink with `args`, returning its exit status and every record
/// request it sent.
fn run(args: &[String], taken: Delivery) -> (i32, Vec<(PathBuf, Value)>) {
    let sent = RefCell::new(Vec::new());
    let code = run_with(args, |state_base, request, _deadline| {
        let request: Value = serde_json::from_slice(request).unwrap();
        sent.borrow_mut().push((state_base.to_path_buf(), request));
        taken
    });
    (code, sent.into_inner())
}

fn snapshot(temp: &Path, workspace: &Path) -> (PathBuf, String) {
    let raw = serde_json::to_vec(&json!({
        "schema": REQUEST_SCHEMA,
        "workspace": workspace,
        "payload": {
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_use_id": "call-1",
            "tool_input": { "command": "pytest" },
            "cwd": workspace,
        },
    }))
    .unwrap();
    let directory = temp.join(format!("{REQUEST_DIRECTORY_PREFIX}record"));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = directory.join(REQUEST_FILE_NAME);
    std::fs::write(&file, &raw).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    (file, hex::encode(Sha256::digest(&raw)))
}

#[test]
fn arguments_that_do_not_parse_name_nowhere_to_record() {
    let (code, sent) = run(&["--harness".to_owned()], Delivery::Queued);
    assert_eq!(code, 126);
    assert!(sent.is_empty());
}

#[test]
fn a_failure_before_the_request_is_read_is_still_recorded() {
    let guard_home = tempfile::tempdir().unwrap();
    let missing = guard_home.path().join("no-such-workspace");
    let args = arguments(guard_home.path(), &missing, &missing, &"0".repeat(64));
    let (code, sent) = run(&args, Delivery::Refused);
    assert_eq!(code, 126);
    // Refused, the record is offered again without the digest an older
    // resident would refuse; both copies share one failure id.
    let [(state_base, request), (_, again)] = sent.as_slice() else {
        panic!("expected two record requests, got {sent:?}");
    };
    assert!(request["request"]["diagnosis"]["message_digest"].is_string());
    assert!(again["request"]["diagnosis"]
        .get("message_digest")
        .is_none());
    assert_eq!(
        request["request"]["failure_id"],
        again["request"]["failure_id"]
    );
    assert_eq!(state_base, &guard_home.path().join("native-runtime"));
    assert_eq!(request["operation"], "hook_evidence_writer");
    let body = &request["request"];
    assert_eq!(body["action"], "submit_contained_failure");
    assert_eq!(body["harness"], "omp");
    assert_eq!(body["kind"], "unauthorized");
    assert_eq!(body["reason_code"], "contained_run_authorization_failed");
    assert_eq!(body["exit_code"], 126);
    assert!(body.get("payload").is_none());
    // The one shared reason code still says which refusal site raised it.
    assert_eq!(body["diagnosis"]["cause"], "workspace_not_a_folder");
    // The resident did not take it, so it waits for the writer.
    let mut saved = Vec::new();
    spool::drain(guard_home.path(), |failure| {
        saved.push(failure.clone());
        true
    });
    let [failure] = saved.as_slice() else {
        panic!("expected one saved failure, got {saved:?}");
    };
    assert_eq!(failure.reason_code, "contained_run_authorization_failed");
    assert_eq!(failure.kind, "unauthorized");
    assert_eq!(
        failure.diagnosis.cause.as_deref(),
        Some("workspace_not_a_folder")
    );
    // The live request names the stop; the saved copy stays readable by an
    // older resident, which refuses unknown fields.
    assert!(body["diagnosis"]["message_digest"].is_string());
    assert!(failure.diagnosis.message_digest.is_none());
}

#[test]
fn a_site_goes_ahead_of_the_authority_ask_cause_and_names_no_path() {
    let mut diagnosis = Diagnosis::default();
    super::name_the_site(&mut diagnosis, &Failure::unauthorized_at("first_authorize"));
    assert_eq!(diagnosis.cause.as_deref(), Some("first_authorize"));
    super::name_the_site(&mut diagnosis, &Failure::unauthorized_at("cd_authorize"));
    assert_eq!(
        diagnosis.cause.as_deref(),
        Some("cd_authorize:first_authorize")
    );
    let mut untouched = Diagnosis::default();
    super::name_the_site(&mut untouched, &Failure::unauthorized());
    assert!(untouched.is_empty());
    assert!(Failure::unauthorized_at("x") == Failure::unauthorized());
}

#[test]
fn a_taken_failure_is_not_saved_and_names_its_authority_time() {
    let guard_home = tempfile::tempdir().unwrap();
    let workspace = std::env::current_dir().unwrap().canonicalize().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (file, digest) = snapshot(temp.path(), &workspace);
    let args = arguments(guard_home.path(), &workspace, &file, &digest);
    let (_, sent) = run(&args, Delivery::Queued);
    let [(_, request)] = sent.as_slice() else {
        panic!("expected one record request, got {sent:?}");
    };
    let diagnosis = &request["request"]["diagnosis"];
    assert_eq!(diagnosis["cause"], "first_authorize:authority_no_answer");
    assert!(diagnosis["authority_elapsed_ms"].is_u64());
    // The record names which stop this was without its text.
    let digest = diagnosis["message_digest"].as_str().unwrap();
    assert_eq!(digest.len(), 12);
    assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(spool::drain(guard_home.path(), |_| true), 0);
}

#[test]
fn a_different_launch_directory_preserves_the_request_and_omits_the_call() {
    let guard_home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let (file, digest) = snapshot(guard_home.path(), workspace.path());
    let args = arguments(guard_home.path(), workspace.path(), &file, &digest);
    let (code, sent) = run(&args, Delivery::Queued);
    assert_eq!(code, 126);
    assert_eq!(sent.len(), 1);
    let body = &sent[0].1["request"];
    assert_eq!(body["diagnosis"]["cause"], "request_digest_or_workspace");
    assert!(body["payload"].is_null());
    assert_eq!(
        hex::encode(Sha256::digest(std::fs::read(file).unwrap())),
        digest
    );
}

#[test]
fn a_failure_after_the_request_is_read_carries_the_call() {
    let guard_home = tempfile::tempdir().unwrap();
    let workspace = std::env::current_dir().unwrap().canonicalize().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (file, digest) = snapshot(temp.path(), &workspace);
    // No resident runs for this Guard home, so authorization fails.
    let args = arguments(guard_home.path(), &workspace, &file, &digest);
    let (code, sent) = run(&args, Delivery::Queued);
    assert_eq!(code, 126);
    let [(_, request)] = sent.as_slice() else {
        panic!("expected one record request, got {sent:?}");
    };
    let body = &request["request"];
    assert_eq!(body["reason_code"], "contained_run_authorization_failed");
    assert_eq!(body["payload"]["tool_use_id"], "call-1");
    assert_eq!(body["payload"]["tool_input"]["command"], "pytest");
}

/// S7: with contained entry on, a raw command the sink cannot authorize ends
/// as a tool error and a record. It never runs on the host instead.
#[test]
fn a_finished_run_is_saved_with_the_stage_timers_its_sink_read() {
    use crate::hook_evidence_writer_op::contained_failure::run::ContainedRun;
    use guard_command::contained_stage_clock::{self as stage_clock, Stage};

    let guard_home = tempfile::tempdir().unwrap();
    let args = arguments(
        guard_home.path(),
        guard_home.path(),
        Path::new("unused"),
        "unused",
    );
    let parsed = super::Arguments::parse(&args).unwrap();
    let seen = super::Seen {
        run: Some(ContainedRun::started(
            "0123456789abcdef0123456789abcdef".to_owned(),
            guard_command::local_supply_chain::Timestamp::now_utc().isoformat(),
            "omp",
            "unknown",
            crate::contained_denial_collector::now_ms(),
        )),
        ..super::Seen::default()
    };
    stage_clock::reset();
    stage_clock::time(Stage::Decision, || ());
    stage_clock::time(Stage::Spawn, || ());
    super::finished(&parsed, &seen, 0, std::time::Instant::now(), true);
    let mut saved = Vec::new();
    spool::claim_with_of::<ContainedRun>(
        guard_home.path(),
        |_| spool::Handling::Submit,
        |run| {
            saved.push(run.clone());
            true
        },
    );
    assert_eq!(saved.len(), 1);
    let stages = saved[0].stages;
    assert_eq!(stages.get(Stage::Decision).count, 1);
    assert_eq!(stages.get(Stage::Spawn).count, 1);
    assert_eq!(stages.get(Stage::Teardown).count, 0);
    assert_eq!(saved[0].exit_code, Some(0));
}

#[test]
fn an_entry_command_the_sink_cannot_authorize_never_runs_on_the_host() {
    let guard_home = tempfile::tempdir().unwrap();
    let gate = guard_command::contained_entry::Gate::new(["omp".to_owned()].into_iter().collect())
        .unwrap();
    guard_command::contained_entry::write(guard_home.path(), &gate).unwrap();
    let workspace = std::env::current_dir().unwrap().canonicalize().unwrap();
    let marker = guard_home.path().join("ran-on-host");
    let command = format!(
        "touch '{}'",
        marker.display().to_string().replace('\'', "'\\''")
    );
    let raw = serde_json::to_vec(&json!({
        "schema": REQUEST_SCHEMA,
        "workspace": workspace,
        "payload": {
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_use_id": "call-entry",
            "tool_input": { "command": command },
            "cwd": workspace,
        },
    }))
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join(format!("{REQUEST_DIRECTORY_PREFIX}entry"));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = directory.join(REQUEST_FILE_NAME);
    std::fs::write(&file, &raw).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let digest = hex::encode(Sha256::digest(&raw));
    let args = arguments(guard_home.path(), &workspace, &file, &digest);
    let (code, sent) = run(&args, Delivery::Unconfirmed);
    assert_eq!(code, 126);
    assert!(!file.exists(), "the valid request must reach authorization");
    assert!(!marker.exists(), "the command ran outside the sandbox");
    // An unconfirmed send may have been queued, so it is never sent twice.
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].1["request"]["reason_code"],
        "contained_run_authorization_failed"
    );
}

#[test]
fn one_stop_site_keeps_one_digest_whatever_the_error() {
    let refused = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
    let first = Failure::at_site(
        "sandbox_unavailable",
        "git could not start".to_owned(),
        refused,
    );
    let second = Failure::at_site(
        "sandbox_unavailable",
        "git could not start".to_owned(),
        missing,
    );
    assert_ne!(first.message, second.message);
    assert_eq!(
        message_digest(first.digest_text()),
        message_digest(second.digest_text())
    );
    let fixed = Failure::new("sandbox_unavailable", "fixed text");
    assert_eq!(fixed.digest_text(), "fixed text");
}
