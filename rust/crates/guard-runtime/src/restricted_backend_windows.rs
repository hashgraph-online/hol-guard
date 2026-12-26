use super::*;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use guard_runtime_windows_process::{spawn_contained_output_child, CaptureCommand};

fn start_reader(reader: io::PipeReader) -> io::Result<Receiver<io::Result<CapturedStream>>> {
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("restricted-backend-output".to_owned())
        .spawn(move || {
            let _ = send.send(drain_bounded(reader, OUTPUT_LIMIT));
        })?;
    Ok(receive)
}

fn read_captured(
    receiver: Receiver<io::Result<CapturedStream>>,
    deadline: Instant,
) -> io::Result<CapturedStream> {
    receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| io::Error::other("Restricted output did not close after job cleanup"))?
}

fn not_started(timed_out: bool) -> CapturedRun {
    CapturedRun {
        code: 1,
        timed_out,
        stdout: (Vec::new(), false),
        stderr: (Vec::new(), false),
    }
}

pub(super) fn capture_request(
    request: &Request,
    mut input: BufReader<io::Stdin>,
) -> io::Result<CapturedRun> {
    // Bytes buffered after the request already mean cancellation; do not launch.
    if !input.buffer().is_empty() {
        return Ok(not_started(false));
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
    let deadline = Instant::now() + Duration::from_secs(request.timeout_seconds);
    let (out_read, out_write) = io::pipe()?;
    let stdout = start_reader(out_read)?;
    let (stderr, err_write) = if request.merge_stderr {
        (None, out_write.try_clone()?)
    } else {
        let (read, write) = io::pipe()?;
        (Some(start_reader(read)?), write)
    };
    if stopped.load(Ordering::Acquire) {
        return Ok(not_started(false));
    }
    let Some(mut child) = spawn_contained_output_child(command, &out_write, &err_write, deadline)?
    else {
        return Ok(not_started(true));
    };
    drop((out_write, err_write));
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
    let cleanup = Instant::now() + Duration::from_secs(2);
    child.terminate_and_wait(cleanup)?;
    let (code, timed_out) = waited?;
    Ok(CapturedRun {
        code,
        timed_out,
        stdout: read_captured(stdout, cleanup)?,
        stderr: match stderr {
            Some(stderr) => read_captured(stderr, cleanup)?,
            None => (Vec::new(), false),
        },
    })
}
