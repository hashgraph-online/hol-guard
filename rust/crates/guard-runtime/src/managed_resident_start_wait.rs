#![forbid(unsafe_code)]

use std::time::Instant;

use super::{containment, CLIENT_RETRY_DELAY};
use crate::managed_resident::EVIDENCE_SUBMISSION_UNCERTAIN;

/// Wait for an authenticated response, not for a child that has already exited.
/// The caller finishes the request and decides whether to clean up the child.
pub(super) fn wait_for_response(
    child: &mut containment::SpawnedManaged,
    deadline: Instant,
    poll_response: impl FnMut() -> Result<Option<Vec<u8>>, String>,
) -> Result<Vec<u8>, String> {
    wait_with(deadline, poll_response, || {
        containment::spawned_has_exited(child)
    })
}

/// Preserve a writer that may have accepted evidence before losing its reply.
/// Other failed requests retain their error after successful cleanup.
pub(super) fn finish_request<T>(
    request_result: Result<Vec<u8>, String>,
    preserve_evidence_owner: bool,
    child: T,
    keep: impl FnOnce(T),
    cleanup: impl FnOnce(T) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    if preserve_evidence_owner
        && (request_result.is_ok()
            || matches!(&request_result, Err(error) if error == EVIDENCE_SUBMISSION_UNCERTAIN))
    {
        keep(child);
        return request_result;
    }
    match request_result {
        Ok(response) => Ok(response),
        Err(error) => {
            cleanup(child)?;
            Err(error)
        }
    }
}

pub(super) fn reap_writer(child: containment::SpawnedManaged) {
    #[cfg(unix)]
    let _ = wait_for_writer_exit(child);
    #[cfg(not(unix))]
    drop(child);
}

#[cfg(unix)]
fn wait_for_writer_exit(
    mut child: containment::SpawnedManaged,
) -> std::io::Result<std::thread::JoinHandle<bool>> {
    std::thread::Builder::new()
        .name("native-evidence-reaper".to_owned())
        .spawn(move || child.wait().is_ok_and(|status| status.success()))
}

/// Poll authenticated discovery and owned-child liveness within the same deadline.
fn wait_with(
    deadline: Instant,
    mut poll_response: impl FnMut() -> Result<Option<Vec<u8>>, String>,
    mut exited: impl FnMut() -> Result<bool, String>,
) -> Result<Vec<u8>, String> {
    loop {
        if Instant::now() >= deadline {
            return Err("native_resident_start_timeout".to_owned());
        }
        // Discovery and authentication remain authoritative. Another resident
        // may answer even if this spawn lost the race for the owner lock.
        if let Some(response) = poll_response()? {
            return Ok(response);
        }
        if exited()? {
            // Even a successful exit cannot serve a request. Use a registered,
            // finite code; do not forward child stderr, exit values or paths.
            return Err("native_resident_managed_exit_failed".to_owned());
        }
        std::thread::sleep(
            CLIENT_RETRY_DELAY.min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Give polling fixtures enough time to test state transitions rather than scheduler latency.
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    /// An observed exit stops startup on the first unanswered poll.
    #[test]
    fn exited_child_fails_on_first_poll_without_waiting_for_timeout() {
        let mut polls = 0;
        let result = wait_with(
            deadline(),
            || {
                polls += 1;
                Ok(None)
            },
            || Ok(true),
        );
        assert_eq!(result.unwrap_err(), "native_resident_managed_exit_failed");
        assert_eq!(polls, 1);
    }

    /// A live child retains the opportunity to publish a response on a later poll.
    #[test]
    fn live_child_can_publish_after_multiple_polls() {
        let mut polls = 0;
        let result = wait_with(
            deadline(),
            || {
                polls += 1;
                Ok((polls == 3).then(|| b"authenticated response".to_vec()))
            },
            || Ok(false),
        );
        assert_eq!(result.unwrap(), b"authenticated response");
        assert_eq!(polls, 3);
    }

    /// An exit observed after a live probe terminates the startup wait.
    #[test]
    fn child_exit_after_an_initial_live_probe_stops_waiting() {
        let mut probes = 0;
        let result = wait_with(
            deadline(),
            || Ok(None),
            || {
                probes += 1;
                Ok(probes == 2)
            },
        );
        assert_eq!(result.unwrap_err(), "native_resident_managed_exit_failed");
        assert_eq!(probes, 2);
    }

    /// A live but unresponsive child remains bounded by the original deadline.
    #[test]
    fn live_child_without_a_response_still_times_out() {
        let result = wait_with(
            Instant::now() + Duration::from_millis(2),
            || Ok(None),
            || Ok(false),
        );
        assert_eq!(result.unwrap_err(), "native_resident_start_timeout");
    }

    /// An authenticated response wins without requiring this spawn to remain alive.
    #[test]
    fn authenticated_response_wins_over_spawn_exit() {
        let result = wait_with(
            deadline(),
            || Ok(Some(b"authenticated response".to_vec())),
            || panic!("no liveness probe needed once a resident answered"),
        );
        assert_eq!(result.unwrap(), b"authenticated response");
    }

    /// Neither discovery failure nor unavailable process status is mistaken for readiness.
    #[test]
    fn discovery_and_process_probe_errors_remain_failures() {
        let result = wait_with(
            deadline(),
            || Err("native_resident_state_invalid".to_owned()),
            || panic!("discovery failure must not be hidden"),
        );
        assert_eq!(result.unwrap_err(), "native_resident_state_invalid");
        let result = wait_with(
            deadline(),
            || Ok(None),
            || Err("native_resident_supervisor_wait_failed".to_owned()),
        );
        assert_eq!(
            result.unwrap_err(),
            "native_resident_supervisor_wait_failed"
        );
    }

    /// An expired request performs no additional discovery or child probing.
    #[test]
    fn expired_deadline_does_not_probe_or_send() {
        let result = wait_with(
            Instant::now(),
            || panic!("deadline expired"),
            || panic!("deadline expired"),
        );
        assert_eq!(result.unwrap_err(), "native_resident_start_timeout");
    }

    /// Owned-handle probing distinguishes a waiting child from one that has exited.
    #[cfg(unix)]
    #[test]
    fn process_probe_distinguishes_live_child_from_successful_exit() {
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert!(!containment::spawned_has_exited(&mut child).unwrap());
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        assert!(containment::spawned_has_exited(&mut child).unwrap());
        assert_eq!(
            wait_for_response(&mut child, deadline(), || Ok(None)).unwrap_err(),
            "native_resident_managed_exit_failed"
        );
    }

    /// Exercise the production result/cleanup path and assert its final Unix caller error.
    #[cfg(unix)]
    #[test]
    fn caller_returns_containment_failure_for_exited_child() {
        let root = std::env::temp_dir().join(format!(
            "hol-guard-start-exit-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let invalid_scope = root.join("not-a-directory");
        std::fs::write(&invalid_scope, b"invalid scope").unwrap();
        for scope in [&root, &invalid_scope] {
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", "exit 1"])
                .spawn()
                .unwrap();
            // Synchronize the fixture, avoiding a scheduler-dependent exit race.
            assert!(!child.wait().unwrap().success());
            let request_result = wait_for_response(&mut child, deadline(), || Ok(None));
            let result = finish_request(
                request_result,
                false,
                &mut child,
                |_| unreachable!(),
                |child| {
                    containment::abort_spawned_managed(
                        child,
                        scope,
                        &"0".repeat(64),
                        1,
                        &[0; crate::AUTH_TOKEN_BYTES],
                        deadline(),
                    )
                },
            );
            assert_eq!(
                result,
                Err("native_resident_spawn_containment_failed".to_owned())
            );
            assert!(child.try_wait().unwrap().is_some());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A proven cleanup preserves the request error and executes exactly once.
    #[test]
    fn caller_preserves_original_failure_when_cleanup_succeeds() {
        let mut cleanups = 0;
        let result = finish_request(
            Err("native_resident_managed_exit_failed".to_owned()),
            true,
            (),
            |_| panic!("failed startup must clean up the resident"),
            |_| {
                cleanups += 1;
                Ok(())
            },
        );
        assert_eq!(result.unwrap_err(), "native_resident_managed_exit_failed");
        assert_eq!(cleanups, 1);
    }

    /// A valid response must not tear down the resident that supplied it.
    #[test]
    fn caller_returns_success_without_cleanup() {
        let mut retained = false;
        let result = finish_request(
            Ok(b"authenticated response".to_vec()),
            true,
            (),
            |_| retained = true,
            |_| panic!("successful requests must not clean up the resident"),
        );
        assert_eq!(result.unwrap(), b"authenticated response");
        assert!(retained);
    }

    #[test]
    fn cold_writer_keeps_running_after_accepting_evidence_without_a_reply() {
        let mut submissions = 0;
        let request_result = wait_with(
            deadline(),
            || {
                submissions += 1;
                Err(EVIDENCE_SUBMISSION_UNCERTAIN.to_owned())
            },
            || panic!("uncertain delivery must end startup polling"),
        );
        let mut retained = false;
        let result = finish_request(
            request_result,
            true,
            (),
            |_| retained = true,
            |_| panic!("the newly started writer must stay alive to drain its queue"),
        );
        assert_eq!(result.unwrap_err(), EVIDENCE_SUBMISSION_UNCERTAIN);
        assert_eq!(submissions, 1);
        assert!(retained);
    }

    #[cfg(unix)]
    #[test]
    fn writer_reaper_waits_for_the_child_to_exit_on_its_own() {
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let reaper = wait_for_writer_exit(child).unwrap();
        drop(input);
        assert!(reaper.join().unwrap());
    }
}
