//! The last step before a boxed command: compare each granted path with what
//! was checked when the plan was made, tell the sink, and become the command.
//!
//! The answer goes over a socket the sink listens on. The sink takes the
//! first connection, which is this one because nothing else runs in the box
//! yet, and the connection closes when the command starts. So the command can
//! neither give an answer of its own nor take this one back.

use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) use guard_command::restricted_pytest::PIN_CHECK_VERB as VERB;

/// The socket's name in the box's private directory.
const SOCKET_NAME: &str = "pins.sock";
const MATCHED: &[u8] = b"matched";
const CHANGED: &[u8] = b"changed";
/// Exit code when the command was not started, as `bwrap` reports it.
const START_FAILED: i32 = 1;

pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.first().map(String::as_str) == Some(VERB)
}

/// What stands at `path`: device, inode, file type and, for a file, its link
/// count. The link itself when the path is one.
pub(crate) fn identity(path: &Path) -> Option<[u64; 4]> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    // A directory grant gains names as ordinary work goes on.
    let names = if metadata.is_file() {
        metadata.nlink()
    } else {
        0
    };
    let kind = u64::from(metadata.mode()) & 0o170_000;
    Some([metadata.dev(), metadata.ino(), kind, names])
}

type Pin = (PathBuf, [u64; 4]);

/// `pin-check <socket> (<path> <dev> <ino> <type> <links>)* -- <command…>`.
fn parse(arguments: &[String]) -> Option<(&str, Vec<Pin>, &[String])> {
    let [verb, socket, rest @ ..] = arguments else {
        return None;
    };
    let mut rest = rest;
    let mut pins = Vec::new();
    loop {
        match rest {
            [separator, command @ ..] if separator == "--" => {
                return (verb == VERB && !command.is_empty()).then_some((socket, pins, command));
            }
            [path, device, inode, kind, names, more @ ..] => {
                let number = |text: &String| text.parse::<u64>().ok();
                pins.push((
                    PathBuf::from(path),
                    [
                        number(device)?,
                        number(inode)?,
                        number(kind)?,
                        number(names)?,
                    ],
                ));
                rest = more;
            }
            _ => return None,
        }
    }
}

pub(crate) fn main(arguments: &[String]) -> i32 {
    let Some((socket, pins, command)) = parse(arguments) else {
        return START_FAILED;
    };
    // With no way to answer, run nothing: the sink reports a box that never
    // started.
    let Ok(mut sink) = UnixStream::connect(socket) else {
        return START_FAILED;
    };
    if pins
        .iter()
        .any(|(path, seen)| identity(path) != Some(*seen))
    {
        let _ = sink.write_all(CHANGED);
        return START_FAILED;
    }
    if sink.write_all(MATCHED).is_err() {
        return START_FAILED;
    }
    drop(sink);
    let error = std::process::Command::new(&command[0])
        .args(&command[1..])
        .exec();
    eprintln!("bwrap: execvp {}: {error}", command[0]);
    START_FAILED
}

/// What the check in the box said.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Every granted path matched, and the command was started.
    Matched,
    /// A granted path differed, and nothing ran.
    Changed,
    /// The box never reached the check.
    Silent,
}

/// The sink's end of the check.
pub(crate) struct Listener {
    listener: UnixListener,
    socket: PathBuf,
}

impl Listener {
    pub(crate) fn open(private_root: &Path) -> std::io::Result<Self> {
        let socket = private_root.join(SOCKET_NAME);
        let listener = UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, socket })
    }

    /// The `pin_check` field of the request for the box's command line.
    pub(crate) fn request(&self, runtime: &Path) -> Option<serde_json::Value> {
        let runtime = runtime.canonicalize().ok()?;
        Some(serde_json::json!({
            "runtime": runtime.to_str()?,
            "socket": self.socket.to_str()?,
        }))
    }

    /// Read the first connection's answer, once the box has ended.
    pub(crate) fn answer(self) -> Answer {
        let Ok((stream, _)) = self.listener.accept() else {
            return Answer::Silent;
        };
        let mut said = Vec::new();
        let read = stream
            .set_nonblocking(false)
            .and_then(|()| stream.set_read_timeout(Some(Duration::from_secs(1))))
            .and_then(|()| (&stream).take(16).read_to_end(&mut said));
        match (read, said.as_slice()) {
            (Ok(_), MATCHED) => Answer::Matched,
            (Ok(_), CHANGED) => Answer::Changed,
            _ => Answer::Silent,
        }
    }
}

#[cfg(test)]
#[path = "contained_pin_check_tests.rs"]
mod tests;
