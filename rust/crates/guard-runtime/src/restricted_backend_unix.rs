use super::*;
use std::io::{self, BufRead, BufReader};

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
    let deadline = std::time::Instant::now() + Duration::from_secs(request.timeout_seconds);
    // Register the child before reading stdin so a forwarded signal never finds an empty slot.
    let mut child = {
        let mut running = signals.running.lock().unwrap_or_else(|error| error.into_inner());
        let child = guard_contained_process::RestrictedChild::spawn(
            command,
            limits::resources(ceiling),
            request.node_virtual_address_space,
            deadline,
        )?;
        running.child = i32::try_from(child.id()).ok();
        child
    };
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
            forward(&running, signal);
            if signal == Signal::SIGKILL {
                break;
            }
        })?;
    loop {
        let mut running = signals.running.lock().unwrap_or_else(|error| error.into_inner());
        let timed_out = std::time::Instant::now() >= deadline;
        match child.try_wait() {
            Ok(Some(status)) => {
                running.child = None;
                return Ok((exit_code(status), timed_out));
            }
            Err(error) => {
                let _ = child.terminate();
                let _ = child.wait();
                running.child = None;
                return Err(error);
            }
            Ok(None) if timed_out => {
                let terminated = child.terminate();
                let status = child.wait();
                running.child = None;
                terminated?;
                return Ok((exit_code(status?), true));
            }
            Ok(None) => {}
        }
        drop(running);
        std::thread::sleep(Duration::from_millis(10));
    }
}
