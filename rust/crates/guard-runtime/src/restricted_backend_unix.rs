use super::*;
use guard_contained_process::RestrictedOutcome;
use std::io::{self, BufRead, BufReader};
use std::sync::atomic::{AtomicBool, Ordering};

fn outcome_result(outcome: RestrictedOutcome) -> (i32, bool) {
    match outcome {
        RestrictedOutcome::Target(status) => (exit_code(status), false),
        RestrictedOutcome::Deadline => (128 + Signal::SIGKILL as i32, true),
        RestrictedOutcome::Cancelled => (128 + Signal::SIGKILL as i32, false),
    }
}

pub(crate) fn supervise_backend(
    request: &crate::restricted_backend::Request,
    stdout: &File,
    stderr: &File,
    mut input: BufReader<io::Stdin>,
) -> io::Result<(i32, bool)> {
    let ceiling = ceiling().map_err(|error| io::Error::other(error.message))?;
    let mut command = Command::new(&request.command[0]);
    command.args(&request.command[1..]);
    crate::restricted_backend::configure(&mut command, request, stdout, stderr)?;
    let signals = Signals::try_install()?;
    let running = Arc::clone(&signals.running);
    let cancelled = Arc::new(AtomicBool::new(false));
    let input_cancelled = Arc::clone(&cancelled);
    std::thread::Builder::new()
        .name("restricted-backend-input".to_owned())
        .spawn(move || loop {
            let mut line = Vec::new();
            let read = (&mut input).take(16).read_until(b'\n', &mut line);
            let signal = match (read, line.as_slice()) {
                (Ok(_), b"2\n") => Signal::SIGINT,
                (Ok(_), b"15\n") => Signal::SIGTERM,
                _ => Signal::SIGKILL,
            };
            if signal == Signal::SIGKILL {
                input_cancelled.store(true, Ordering::Release);
                break;
            }
            forward(&running, signal);
        })?;
    let deadline = std::time::Instant::now() + Duration::from_secs(request.timeout_seconds);
    // The leader enforces the deadline. The client provides only a bounded
    // report window and never invents a target result if the leader is lost.
    let watchdog = deadline + Duration::from_millis(20);
    let mut child = {
        let mut running = signals
            .running
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if cancelled.load(Ordering::Acquire) {
            running.restricted_reply_committed = true;
            return Ok(outcome_result(RestrictedOutcome::Cancelled));
        }
        let child = match guard_contained_process::RestrictedChild::spawn(
            command,
            limits::resources(ceiling),
            request.node_virtual_address_space,
            deadline,
        ) {
            Ok(child) => child,
            Err(error) => {
                running.restricted_reply_committed = true;
                return Err(error);
            }
        };
        running.child = i32::try_from(child.id()).ok();
        child
    };
    loop {
        if cancelled.swap(false, Ordering::AcqRel) {
            child.cancel();
        }
        let mut running = signals
            .running
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match child.try_wait() {
            Ok(Some(outcome)) => {
                running.child = None;
                running.restricted_reply_committed = true;
                return Ok(outcome_result(outcome));
            }
            Err(error) => {
                let _ = child.terminate();
                let _ = child.wait();
                running.child = None;
                running.restricted_reply_committed = true;
                return Err(error);
            }
            Ok(None) if std::time::Instant::now() >= watchdog => {
                let terminated = child.terminate();
                let outcome = child.wait();
                running.child = None;
                running.restricted_reply_committed = true;
                terminated?;
                return outcome.map(outcome_result);
            }
            Ok(None) => {}
        }
        drop(running);
        std::thread::sleep(Duration::from_millis(10));
    }
}
