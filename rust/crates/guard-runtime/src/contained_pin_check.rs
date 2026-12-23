//! The last step before a boxed command: compare each granted path with what
//! was checked when the plan was made, tell the sink, and become the command.
//!
//! The answer goes over a socket the sink listens on. The sink takes one
//! connection, which is this one because nothing else runs in the box yet,
//! stops listening and only then lets the check go on. So the command can
//! neither give an answer of its own nor take this one back.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

pub(crate) use guard_command::restricted_pytest::PIN_CHECK_VERB as VERB;

/// The socket's name in the box's private directory.
const SOCKET_NAME: &str = "pins.sock";
const MATCHED: &[u8] = b"matched";
const CHANGED: &[u8] = b"changed";
/// The sink's reply once it has stopped listening.
const HEARD: &[u8] = b"heard";
/// How long either end waits for the other.
const PATIENCE: Duration = Duration::from_secs(30);
/// How often the sink looks for the box's connection.
const POLL: Duration = Duration::from_millis(5);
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
        let _ = sink.shutdown(Shutdown::Write);
        return START_FAILED;
    }
    if !told(&mut sink) {
        return START_FAILED;
    }
    drop(sink);
    let error = std::process::Command::new(&command[0])
        .args(&command[1..])
        .exec();
    eprintln!("bwrap: execvp {}: {error}", command[0]);
    START_FAILED
}

/// Say the paths matched, and wait until nothing else can be heard.
fn told(sink: &mut UnixStream) -> bool {
    let mut reply = Vec::new();
    sink.write_all(MATCHED).is_ok()
        && sink.shutdown(Shutdown::Write).is_ok()
        && sink.set_read_timeout(Some(PATIENCE)).is_ok()
        && sink.take(16).read_to_end(&mut reply).is_ok()
        && reply == HEARD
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

/// Where the sink reaches the socket it makes in `directory`.
///
/// A socket's address holds about 107 bytes and the private folder sits under
/// `TMPDIR`, which may be longer. Linux names the folder through a descriptor,
/// so the address stays short whatever the folder's path is; without `/proc`
/// no socket is made and nothing runs. The box binds the socket to a short
/// name of its own.
fn address(directory: &Path) -> std::io::Result<(PathBuf, Option<File>)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let open = File::open(directory)?;
        let short = format!("/proc/self/fd/{}/{SOCKET_NAME}", open.as_raw_fd());
        Ok((short.into(), Some(open)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok((directory.join(SOCKET_NAME), None))
    }
}

/// The first connection, or `None` once `ended` is set and none is waiting.
///
/// The listener is never left blocked in `accept`: ending it must not depend
/// on the socket's name still being there to connect to.
fn first(listener: &UnixListener, ended: &AtomicBool) -> Option<UnixStream> {
    listener.set_nonblocking(true).ok()?;
    loop {
        // Read before looking, so a connection made before the end is taken.
        let last = ended.load(Ordering::Acquire);
        match listener.accept() {
            Ok((stream, _)) => return stream.set_nonblocking(false).ok().map(|()| stream),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock && !last => {
                std::thread::park_timeout(POLL);
            }
            Err(_) => return None,
        }
    }
}

/// Take one connection, stop listening, then release whoever sent it.
fn hear(listener: UnixListener, address: &Path, ended: &AtomicBool) -> Answer {
    let Some(stream) = first(&listener, ended) else {
        return Answer::Silent;
    };
    let mut said = Vec::new();
    // macOS sets no timeout on a connection whose other end is gone. What was
    // said is still there, and reading it needs no wait.
    let read = stream
        .set_read_timeout(Some(PATIENCE))
        .or_else(|_| stream.set_nonblocking(true))
        .and_then(|()| (&stream).take(16).read_to_end(&mut said));
    // A process another thread is starting holds a copy of this descriptor
    // until it becomes its program, so closing ours alone is not enough.
    let _ = UnixStream::from(OwnedFd::from(listener)).shutdown(Shutdown::Both);
    let _ = std::fs::remove_file(address);
    let answer = match (read, said.as_slice()) {
        (Ok(_), MATCHED) => Answer::Matched,
        (Ok(_), CHANGED) => Answer::Changed,
        _ => return Answer::Silent,
    };
    // The check goes on only once it reads this.
    let _ = (&stream).write_all(HEARD);
    answer
}

/// The sink's end of the check.
pub(crate) struct Listener {
    socket: PathBuf,
    /// Keeps the descriptor the bound address names open.
    _folder: Option<File>,
    heard: Option<JoinHandle<Answer>>,
    ended: Arc<AtomicBool>,
}

impl Listener {
    pub(crate) fn open(private_root: &Path) -> std::io::Result<Self> {
        let (address, folder) = address(private_root)?;
        let listener = UnixListener::bind(&address)?;
        let heard_at = address.clone();
        let ended = Arc::new(AtomicBool::new(false));
        let ends = Arc::clone(&ended);
        let heard = std::thread::Builder::new()
            .name("pin-check".to_owned())
            .spawn(move || hear(listener, &heard_at, &ends))?;
        Ok(Self {
            socket: private_root.join(SOCKET_NAME),
            _folder: folder,
            heard: Some(heard),
            ended,
        })
    }

    /// The `pin_check` field of the request for the box's command line.
    pub(crate) fn request(&self, runtime: &Path) -> Option<serde_json::Value> {
        let runtime = runtime.canonicalize().ok()?;
        Some(serde_json::json!({
            "runtime": runtime.to_str()?,
            "socket": self.socket.to_str()?,
        }))
    }

    /// The first connection's answer, once the box has ended.
    pub(crate) fn answer(mut self) -> Answer {
        self.close()
    }

    /// Stop listening. A box that never connected says nothing.
    fn close(&mut self) -> Answer {
        let Some(heard) = self.heard.take() else {
            return Answer::Silent;
        };
        self.ended.store(true, Ordering::Release);
        heard.thread().unpark();
        heard.join().unwrap_or(Answer::Silent)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
#[path = "contained_pin_check_tests.rs"]
mod tests;
