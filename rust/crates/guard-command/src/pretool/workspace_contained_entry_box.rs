//! Whether macOS will start a box from this process.

#[cfg(any(all(test, unix), target_os = "macos"))]
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// How long the probe may take. It runs in a few milliseconds; past this the
/// call keeps its review.
#[cfg(target_os = "macos")]
const PROBE_LIMIT: Duration = Duration::from_millis(200);

/// Whether macOS will start a box from this process. It refuses a second
/// sandbox inside one, and a call admitted there would end as a tool error
/// where a review can still be answered. The answer is asked once per process
/// and kept; a probe that ran out of time is asked again by the next call.
/// Linux is probed by `host_eligible`.
pub(super) fn starts() -> bool {
    #[cfg(target_os = "macos")]
    {
        static STARTS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if let Some(&answer) = STARTS.get() {
            return answer;
        }
        let mut probe = Command::new("/usr/bin/sandbox-exec");
        probe
            .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
            .env_clear();
        answer_within(probe, PROBE_LIMIT).is_some_and(|answer| *STARTS.get_or_init(|| answer))
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

/// Whether `command` exits successfully, or `None` when it is still running
/// after `limit`, when it is killed.
#[cfg(any(all(test, unix), target_os = "macos"))]
fn answer_within(mut command: Command, limit: Duration) -> Option<bool> {
    let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Some(false);
    };
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.success()),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(1));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                crate::pretool::screen_trace::step("wc_entry_box:60");
                return None;
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_probe_that_does_not_finish_is_stopped_and_answers_nothing() {
        let mut slow = Command::new("/bin/sleep");
        slow.arg("30");
        let started = Instant::now();
        assert_eq!(answer_within(slow, Duration::from_millis(50)), None);
        assert!(started.elapsed() < Duration::from_secs(10));
        let done = Command::new("/bin/sh");
        assert_eq!(answer_within(done, Duration::from_secs(10)), Some(true));
    }
}
