use super::*;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use guard_runtime_windows_process::{spawn_contained_file_child, CaptureCommand};

pub(super) fn supervise(
    request: &Request,
    stdout: &File,
    stderr: &File,
    mut input: BufReader<io::Stdin>,
) -> io::Result<(i32, bool)> {
    // Bytes buffered after the request already mean cancellation; do not launch.
    if !input.buffer().is_empty() {
        return Ok((1, false));
    }
    let args: Vec<&OsStr> = request.command[1..].iter().map(OsStr::new).collect();
    let environment: Vec<(OsString, OsString)> = request
        .environment
        .iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect();
    let command = CaptureCommand {
        executable: Path::new(&request.command[0]),
        args: &args,
        cwd: &request.cwd,
        environment: &environment,
    };
    let stopped = Arc::new(AtomicBool::new(false));
    let control = Arc::clone(&stopped);
    std::thread::Builder::new()
        .name("restricted-backend-input".to_owned())
        .spawn(move || {
            let mut byte = [0];
            let _ = input.read(&mut byte);
            control.store(true, Ordering::Release);
        })?;
    if stopped.load(Ordering::Acquire) {
        return Ok((1, false));
    }
    let mut child = spawn_contained_file_child(
        command,
        stdout,
        if request.merge_stderr { stdout } else { stderr },
    )?;
    let deadline = Instant::now() + Duration::from_secs(request.timeout_seconds);
    let waited = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok((status as i32, false)),
            Err(error) => break Err(error),
            Ok(None) => {}
        }
        let timed_out = Instant::now() >= deadline;
        if timed_out || stopped.load(Ordering::Acquire) {
            break Ok((1, timed_out));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    child.terminate_and_wait(Instant::now() + Duration::from_secs(2))?;
    waited
}
