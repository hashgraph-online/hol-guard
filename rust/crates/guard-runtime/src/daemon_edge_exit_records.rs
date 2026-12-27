//! Why a standalone daemon stopped, written to the lifecycle journal before
//! it goes.
//!
//! A daemon that ends without a record is indistinguishable from one that
//! was killed, so each way out of `daemon-serve` records its own cause:
//! SIGTERM, the launcher's input closing, a listener failure, a panic on the
//! main thread (with its `file.rs:line`) and a start that never published.
//! SIGKILL and crashes cannot record anything; the next daemon reports those
//! as `unclean_exit_detected`.
//!
//! An explicit SIGINT requests a graceful stop. Watch only signals with
//! default dispositions so a launcher can still leave interrupts ignored.
//! SIGHUP remains unwatched.

use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::super::lifecycle::{self, Details};
use super::NativeReads;

const EXITING: &str = "exiting";
const START_FAILED: &str = "start_failed";

/// Where the main thread last panicked, kept for the record written after
/// the unwind reaches `serve_recording_panic`.
static MAIN_PANIC_LOCATION: Mutex<Option<String>> = Mutex::new(None);

/// Records that this daemon is exiting, and why.
pub(super) fn exiting(home: &Path, reason: &str) {
    record(home, EXITING, reason, None);
}

/// Records a start that ended before the daemon published its state. A home
/// that does not exist is left alone: there is nothing of Guard's to record
/// in, and creating it would invent one.
pub(super) fn start_failed(home: &Path, reason: &str) {
    if home.is_dir() {
        record(home, START_FAILED, reason, None);
    }
}

fn record(home: &Path, event: &str, reason: &str, location: Option<&str>) {
    let details = Details {
        reason: Some(reason),
        location,
        ..Details::default()
    };
    lifecycle::record_details(home, std::process::id(), event, &details);
}

/// Runs the daemon's serve loop. A panic that unwinds out of it is recorded
/// as `exiting` with reason `panic` and the panic's location, then carries on
/// unwinding exactly as it would have.
pub(super) fn serve_recording_panic(home: &Path, serve: impl FnOnce() -> i32) -> i32 {
    remember_main_panic_location();
    match panic::catch_unwind(AssertUnwindSafe(serve)) {
        Ok(code) => code,
        Err(payload) => {
            let location = MAIN_PANIC_LOCATION
                .lock()
                .ok()
                .and_then(|mut location| location.take());
            record(home, EXITING, "panic", location.as_deref());
            panic::resume_unwind(payload)
        }
    }
}

/// Wraps the installed panic hook so a panic on the main thread also leaves
/// its location for `serve_recording_panic`. The existing hook still runs.
fn remember_main_panic_location() {
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        if std::thread::current().name() == Some("main") {
            if let (Some(location), Ok(mut slot)) = (info.location(), MAIN_PANIC_LOCATION.lock()) {
                *slot = Some(panic_location(location.file(), location.line()));
            }
        }
        previous(info);
    }));
}

/// `daemon_edge_serve.rs:12` from a build path, without the directories.
fn panic_location(file: &str, line: u32) -> String {
    let name = file.rsplit(['/', '\\']).next().unwrap_or(file);
    format!("{name}:{line}")
}

// Reserve time for the exit journal and process teardown inside the
// management caller's default signal wait. A particular caller may have a
// shorter deadline; the drain is only a bounded best-effort observation.
const TEARDOWN_RESERVE: Duration = Duration::from_millis(250);

fn drain_deadline() -> Instant {
    Instant::now() + crate::daemon_manage::RETIRE_SIGNAL_GRACE.saturating_sub(TEARDOWN_RESERVE)
}

#[derive(Debug, PartialEq, Eq)]
enum DrainObservation {
    NoPendingObserved,
    PendingAtDeadline,
}

fn observe_drain(deadline: Instant, pending: impl Fn() -> bool) -> DrainObservation {
    loop {
        if !pending() {
            return DrainObservation::NoPendingObserved;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return DrainObservation::PendingAtDeadline;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}

// NoPendingObserved is not a durable acknowledgement: this process only
// observes currently admitted connections and currently enqueued frames.
fn observe_settled(reads: &NativeReads, deadline: Instant) -> DrainObservation {
    observe_drain(deadline, || reads.evidence_drain_pending())
}

/// Permanent shutdown: stop admitting connections and give existing work a
/// bounded chance to cross the evidence transport. No durability claim.
pub(super) fn drain_settled(reads: &NativeReads) {
    let deadline = drain_deadline();
    reads.close_intake();
    if observe_settled(reads, deadline) == DrainObservation::PendingAtDeadline {
        report_unsent(reads);
    }
    crate::browser_live::queue::finish();
}

/// Say in the daemon log that this exit left evidence unsent, so a tool call
/// missing from the history has a recorded cause.
fn report_unsent(reads: &NativeReads) {
    if let Some(config) = reads.config().filter(|_| reads.evidence_unsent()) {
        let _ = super::super::reads::record_diagnostic(
            config.guard_home(),
            "daemon_evidence_unsent",
            Some("exit_deadline"),
        );
    }
}

/// Query the inherited/current disposition without changing it. A process
/// that ignores SIGTERM (or whose disposition cannot be read) must not have
/// its still-serving hook intake permanently closed by this watcher.
#[cfg(unix)]
fn default_term_disposition() -> bool {
    guard_contained_process::termination_signal_is_default()
}

/// Drain before a clean interrupt exit or before re-raising SIGTERM.
///
/// Each watched signal is blocked on the calling
/// thread, which every thread spawned after it inherits, and one watcher
/// waits for it. Call this before the daemon starts any thread. Child
/// processes do not inherit the block: the standard library clears the
/// signal mask of every process it spawns.
#[cfg(unix)]
pub(super) fn record_termination(home: PathBuf, reads: Arc<NativeReads>) {
    use nix::sys::signal::{raise, SigSet, Signal};

    let term = default_term_disposition();
    let interrupt = guard_contained_process::interrupt_signal_is_default()
        && SigSet::thread_get_mask().is_ok_and(|mask| !mask.contains(Signal::SIGINT));
    if !term && !interrupt {
        return;
    }
    let mut watched = SigSet::empty();
    if term {
        watched.add(Signal::SIGTERM);
    }
    if interrupt {
        watched.add(Signal::SIGINT);
    }
    if watched.thread_block().is_err() {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("daemon-signal-watch".to_owned())
        .spawn(move || loop {
            let Ok(signal) = watched.wait() else {
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            };
            if signal == Signal::SIGINT && guard_contained_process::interrupt_signal_is_default() {
                reads.close_intake();
                exiting(&home, "signal_int");
                drain_settled(&reads);
                crate::contained_denial_collector::stop();
                std::process::exit(0);
            }
            if signal == Signal::SIGTERM && default_term_disposition() {
                let deadline = drain_deadline();
                reads.close_signal_intake();
                exiting(&home, "signal_term");
                if observe_settled(&reads, deadline) == DrainObservation::PendingAtDeadline {
                    report_unsent(&reads);
                }
                crate::browser_live::queue::finish();
                // The denial collector's log stream would outlive the resident.
                crate::contained_denial_collector::stop();
            }
            // Preserve the signal's actual disposition, including a handler
            // or ignored signal installed after the watcher started.
            let _ = watched.thread_unblock();
            let _ = raise(signal);
            let _ = watched.thread_block();
            // If raise returned, the process did not terminate. Release only
            // the signal watcher's intake bit, never another shutdown's bit.
            reads.reopen_signal_intake();
        });
    if spawned.is_err() {
        let _ = watched.thread_unblock();
    }
}

#[cfg(not(unix))]
pub(super) fn record_termination(_home: PathBuf, _reads: Arc<NativeReads>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retirement_closes_intake_without_forgetting_admitted_connections() {
        let reads = NativeReads::new(None);
        assert!(reads.begin_connection());
        reads.close_intake();
        assert!(!reads.begin_connection());
        assert_eq!(reads.active_connections(), 1);
        reads.end_connection();
        drain_settled(&reads);
        assert_eq!(reads.active_connections(), 0);
        assert!(!reads.begin_connection());
    }

    #[test]
    fn an_exit_that_leaves_evidence_unsent_says_so_in_the_log() {
        let home = tempfile::tempdir().unwrap();
        let handshake = serde_json::json!({
            "schema": super::super::super::reads::HANDSHAKE_SCHEMA,
            "auth_token": "exit-test-value",
            "guard_home": home.path(),
            "store_path": home.path().join("guard.db"),
            "source": "default",
            "busy_timeout_ms": 2000,
        });
        let reads = NativeReads::new(None);
        reads.accept_handshake(&serde_json::to_vec(&handshake).unwrap());
        let log = home.path().join("logs/daemon.log");
        let logged = || std::fs::read_to_string(&log).unwrap_or_default();
        report_unsent(&reads);
        assert!(!logged().contains("daemon_evidence_unsent"));
        let stuck = super::super::super::library::EvidenceDispatch::stuck();
        let config = reads.config().unwrap();
        assert!(config.evidence_dispatch.set(stuck).is_ok());
        drain_settled(&reads);
        assert!(logged().contains("daemon_evidence_unsent"));
        assert!(logged().contains("exit_deadline"));
    }

    #[test]
    fn drain_observation_distinguishes_pending_at_the_bound() {
        let now = Instant::now();
        assert_eq!(
            observe_drain(now, || false),
            DrainObservation::NoPendingObserved
        );
        assert_eq!(
            observe_drain(now, || true),
            DrainObservation::PendingAtDeadline
        );
        assert_eq!(
            crate::daemon_manage::RETIRE_SIGNAL_GRACE.saturating_sub(TEARDOWN_RESERVE),
            Duration::from_millis(750)
        );
    }

    #[cfg(unix)]
    #[test]
    fn returning_signal_reopens_only_its_own_intake() {
        let reads = NativeReads::new(None);
        assert!(reads.begin_connection());
        reads.close_signal_intake();
        assert!(!reads.begin_connection());
        reads.reopen_signal_intake();
        assert!(reads.begin_connection());
        assert_eq!(reads.active_connections(), 2);
        reads.close_signal_intake();
        reads.close_intake();
        reads.reopen_signal_intake();
        assert!(!reads.begin_connection());
        reads.end_connection();
        reads.end_connection();
        assert_eq!(reads.active_connections(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn inherited_ignored_sigterm_keeps_intake_open() {
        const CHILD: &str = "HOL_GUARD_TEST_IGNORED_SIGTERM_CHILD";
        if std::env::var_os(CHILD).is_some() {
            // The isolated child inherits an ignored SIGTERM from its
            // launcher; the parent and other tests never change disposition.
            assert!(!default_term_disposition());
            let home = tempfile::tempdir().unwrap();
            let reads = Arc::new(NativeReads::new(None));
            record_termination(home.path().to_path_buf(), Arc::clone(&reads));
            nix::sys::signal::raise(nix::sys::signal::Signal::SIGTERM).unwrap();
            assert!(reads.begin_connection());
            reads.end_connection();
            assert!(!reads.intake_closed());
            println!("ignored-sigterm-child-confirmed");
            return;
        }
        let test = format!(
            "{}::inherited_ignored_sigterm_keeps_intake_open",
            module_path!().split_once("::").unwrap().1
        );
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; exec \"$@\"", "sigterm-fixture"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("ignored-sigterm-child-confirmed"));
    }

    #[test]
    fn panic_locations_keep_only_the_file_name() {
        assert_eq!(
            panic_location("/build/rust/crates/guard-runtime/src/daemon_edge.rs", 40),
            "daemon_edge.rs:40"
        );
        assert_eq!(panic_location("src\\daemon_edge.rs", 7), "daemon_edge.rs:7");
    }

    #[test]
    fn a_start_failure_in_a_missing_home_writes_nothing() {
        let parent = tempfile::tempdir().unwrap();
        let missing = parent.path().join("absent");
        start_failed(&missing, "launch_config_invalid");
        assert!(!missing.exists());
    }

    #[test]
    fn a_start_failure_is_journaled_with_its_reason() {
        let home = tempfile::tempdir().unwrap();
        start_failed(home.path(), "listen_failed");
        let (events, _) = lifecycle::load_events(home.path(), 10, false);
        let last = events.last().expect("a start_failed record");
        assert_eq!(last["event"], START_FAILED);
        assert_eq!(last["reason"], "listen_failed");
        assert_eq!(last["pid"], std::process::id());
    }
}
