//! S7: a sandbox that fails to start ends the run as a recorded failure and
//! never runs the command anywhere else.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;

use super::super::{run_backend, Notes, Signals};
use super::*;

fn launcher_line() -> Vec<u8> {
    format!("{SANDBOX_UNAVAILABLE}: {LAUNCH_FAILED}: exec failed\n").into_bytes()
}

#[test]
fn only_a_named_start_failure_at_its_own_status_is_an_outage() {
    assert!(never_started(126, &launcher_line()));
    assert!(!never_started(0, &launcher_line()));
    assert!(!never_started(127, &launcher_line()));
    let backend = [BACKEND.1, b"sandbox_apply: Operation not permitted\n"].concat();
    for code in BACKEND.0 {
        assert!(never_started(*code, &backend));
    }
    assert!(!never_started(0, &backend));
    assert!(!never_started(2, &backend));
    assert!(!never_started(BACKEND.0[0], b"error: the test failed\n"));
    let missing = [BACKEND.1, MISSING_PROGRAM, b"rg failed\n"].concat();
    for code in BACKEND.0 {
        assert!(!never_started(*code, &missing));
    }
    let later = [b"output first\n".as_slice(), &backend].concat();
    assert!(!never_started(BACKEND.0[0], &later));
}

#[test]
fn a_missing_or_unusable_backend_is_refused_before_anything_spawns() {
    let directory = tempfile::tempdir().unwrap();
    let plain = directory.path().join("backend");
    std::fs::write(&plain, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o600)).unwrap();
    let refused = [
        Vec::new(),
        vec![directory.path().join("absent").display().to_string()],
        vec!["sandbox-exec".to_owned()],
        vec![directory.path().display().to_string()],
        vec![plain.display().to_string()],
    ];
    for backend in refused {
        assert_eq!(preflight(&backend), Err(failure()), "{backend:?}");
    }
    std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(preflight(&[plain.display().to_string()]), Ok(()));
}

/// The command after a missing backend never runs: not in the box, and not
/// on the host in its place.
#[test]
fn a_run_whose_backend_is_missing_fails_and_runs_nothing() {
    let workspace = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let marker = workspace.path().join("ran");
    let backend = [
        workspace.path().join("no-sandbox").display().to_string(),
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        format!("touch '{}'", marker.display()),
    ];
    let environment = BTreeMap::from([("PATH".to_owned(), "/usr/bin:/bin".to_owned())]);
    let outcome = run_backend(
        &backend,
        &environment,
        workspace.path(),
        scratch.path(),
        &Signals::install(),
        10,
        Notes::Silent,
        false,
    );
    assert_eq!(outcome, Err(failure()));
    assert!(!marker.exists(), "the command ran without its sandbox");
}

#[test]
fn a_boundary_the_launch_helper_refused_is_a_box_that_never_started() {
    let refused = format!("{REFUSED_LINE}\nBoundary check failed: a fixed sentence.\n");
    // Only Linux has the helper; elsewhere a command printed the line itself.
    assert_eq!(
        boundary_refused(126, refused.as_bytes()),
        cfg!(target_os = "linux")
    );
    assert!(!boundary_refused(1, refused.as_bytes()));
    assert!(!boundary_refused(0, refused.as_bytes()));
    assert!(!boundary_refused(126, b"the command's own output\n"));
    assert!(!boundary_refused(126, format!("x\n{refused}").as_bytes()));
    assert_eq!(boundary_failure().reason, BOUNDARY_UNAVAILABLE);
}
