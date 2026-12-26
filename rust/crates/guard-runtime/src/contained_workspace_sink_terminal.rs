//! A pseudo-terminal of the run's own, for the few commands that insist on one (GSR-T037).
//!
//! Most contained commands read nothing and write to files the sink replays, so they get no
//! terminal. A command that checks `isatty` (a terminal width probe, a container client asked
//! for `-t`, a REPL) fails or changes behavior without one. For those the run gets a new
//! pseudo-terminal pair: the sandboxed command holds the slave as its three standard streams, and
//! the sink reads the master into the run's output capture, so the output is replayed, shaped
//! and checked for denials exactly as before. It is never the user's terminal, and nothing is
//! ever written to the master, so the command reads end of input and no input reaches it.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::pty::{openpty, Winsize};

/// The window the run's terminal reports.
const ROWS: u16 = 24;
const COLUMNS: u16 = 80;
/// How long the pump waits for output before it checks whether the run is over.
const IDLE_MS: u8 = 50;

/// Programs that need a terminal whatever their arguments.
const ALWAYS: [&str; 5] = ["tty", "stty", "tput", "script", "unbuffer"];
/// Container and remote clients that take `-t` to ask for one.
const ON_REQUEST: [&str; 4] = ["ssh", "docker", "podman", "kubectl"];

/// Whether the reviewed command text names a program that needs a terminal. A command it does
/// not recognise runs as before, with no terminal.
pub(super) fn needed(command: &str) -> bool {
    command.split(['|', ';', '&', '\n']).any(segment_needs_one)
}

fn segment_needs_one(part: &str) -> bool {
    let words: Vec<&str> = part.split_whitespace().collect();
    let Some(program) = words
        .iter()
        .find(|word| !word.contains('='))
        .and_then(|word| word.rsplit('/').next())
    else {
        return false;
    };
    ALWAYS.contains(&program)
        || (ON_REQUEST.contains(&program)
            && (program == "ssh" || words.iter().any(|word| ["run", "exec"].contains(word)))
            && words.iter().any(|word| asks_for_terminal(word)))
}

/// `-t`, `-it`, `-ti`, `-tty`-style short flags, never a long option or a value.
fn asks_for_terminal(word: &str) -> bool {
    word.strip_prefix('-')
        .is_some_and(|flags| !flags.starts_with('-') && flags.len() <= 4 && flags.contains('t'))
}

/// The master end, with the thread that copies its output.
pub(super) struct Master(OwnedFd);

/// The end the sandboxed command holds. Dropping it, after the command has started, is what lets
/// the pump see the command end.
pub(super) struct Slave(OwnedFd);

/// A new pair, or `None` when the host cannot make one: the run then goes without a terminal.
pub(super) fn open() -> Option<(Master, Slave)> {
    let size = Winsize {
        ws_row: ROWS,
        ws_col: COLUMNS,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let pair = openpty(&size, None).ok()?;
    Some((Master(pair.master), Slave(pair.slave)))
}

impl Slave {
    /// A fresh standard stream on the slave.
    pub(super) fn stdio(&self) -> std::io::Result<Stdio> {
        Ok(Stdio::from(self.0.try_clone()?))
    }
}

impl Master {
    /// Copy what the command writes into `capture` until it ends.
    pub(super) fn pump(self, capture: File) -> Pump {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = std::thread::spawn(move || copy(self.0, capture, &flag));
        Pump {
            stop,
            handle: Some(handle),
        }
    }
}

pub(super) struct Pump {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Pump {
    /// Wait for the rest of the output, once the command and every holder of the slave are gone.
    pub(super) fn finish(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn copy(master: OwnedFd, mut capture: File, stop: &AtomicBool) {
    let mut master = File::from(master);
    let mut buffer = [0u8; 8192];
    loop {
        let mut watched = [PollFd::new(master.as_fd(), PollFlags::POLLIN)];
        match poll(&mut watched, PollTimeout::from(IDLE_MS)) {
            Ok(0) => {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
            }
            Ok(_) => match master.read(&mut buffer) {
                Ok(count) if count > 0 => {
                    if capture.write_all(&buffer[..count]).is_err() {
                        return;
                    }
                }
                // End of output, or the slave closed (EIO on Linux).
                _ => return,
            },
            Err(nix::errno::Errno::EINTR) => {}
            Err(_) => return,
        }
    }
}

#[cfg(test)]
#[path = "contained_workspace_sink_terminal_tests.rs"]
mod tests;
