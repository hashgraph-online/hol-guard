//! Running a hook bridge as a child of the hook a harness started.
//!
//! Codex and Claude Code let a tool call run when its hook crashes, times out
//! or prints something they cannot read. The process they start therefore runs
//! the bridge as a child of itself, passes a whole answer on, and answers for
//! a child that gives none in time. What it answers is the harness's own
//! (`codex_hook_bridge_supervisor`, `claude_hook_bridge_supervisor`).
//!
//! The child reads its input by length from a pipe the supervisor then keeps
//! open. The pipe closing means the supervisor is gone, and the child exits.

use std::io::{self, BufRead, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::pyjson;

/// Put before the hook's own arguments to run the bridge itself.
pub(crate) const CHILD_FLAG: &str = "--supervised-child";
const MAX_ANSWER_BYTES: usize = 4 * 1024 * 1024;
/// How long output may trail a child that already exited.
const TRAILING_OUTPUT: Duration = Duration::from_millis(200);
const POLL: Duration = Duration::from_millis(10);
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The input as the supervisor sends it: its length on one line, then it.
/// More than `most` bytes is an error.
pub(crate) fn read_framed(source: &mut impl BufRead, most: usize) -> io::Result<Vec<u8>> {
    let mut header = String::new();
    source.read_line(&mut header)?;
    let length = header
        .trim_end()
        .parse::<usize>()
        .ok()
        .filter(|length| *length <= most)
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut raw = vec![0; length];
    source.read_exact(&mut raw)?;
    Ok(raw)
}

pub(crate) fn framed(input: &[u8]) -> Vec<u8> {
    let mut sent = format!("{}\n", input.len()).into_bytes();
    sent.extend_from_slice(input);
    sent
}

/// Nothing follows the input, so this read ends only when the pipe closes.
pub(crate) fn exit_when_the_supervisor_goes() {
    std::thread::spawn(|| {
        let _ = io::stdin().read(&mut [0]);
        std::process::exit(1);
    });
}

/// Print this process's one answer. False when it was already given, so two
/// threads can never print two.
pub(crate) fn write_stdout(text: &str) -> bool {
    static ANSWERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if ANSWERED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return false;
    }
    let mut stdout = io::stdout().lock();
    let _ = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush());
    true
}

/// This binary. Linux names the running image, which an update cannot swap.
pub(crate) fn own_command() -> Option<Command> {
    if cfg!(target_os = "linux") {
        return Some(Command::new("/proc/self/exe"));
    }
    std::env::current_exe().ok().map(Command::new)
}

#[derive(Debug, PartialEq)]
pub(crate) struct Answer {
    pub(crate) stdout: String,
    pub(crate) code: i32,
}

impl Answer {
    /// Whether the harness would read this as what the bridge meant. The
    /// Codex Desktop probe answers a refusal with exit code 1.
    pub(crate) fn usable(&self, desktop_lane: bool) -> bool {
        let object = || pyjson::parse_mapping_lone_surrogates(&self.stdout).is_ok();
        match self.code {
            // The bridge always prints an object, so silence is a lost answer.
            0 => object(),
            1 => desktop_lane && object(),
            _ => false,
        }
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Failure {
    Spawn,
    Timeout,
}

/// Run `command` with `input` and collect what it prints within `limit`. A
/// child ended by a signal reports the exit code -1.
pub(crate) fn supervise(
    mut command: Command,
    input: Vec<u8>,
    limit: Duration,
) -> Result<Answer, Failure> {
    let deadline = Instant::now() + limit;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // A hook with no console must not open one for its child.
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| Failure::Spawn)?;
    // The handle keeps the pipe it returns open until this function ends.
    let _writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
            stdin
        })
    });
    let chunks = read_in_background(child.stdout.take());
    let mut bytes = Vec::new();
    let mut open = true;
    let mut exited_at = None;
    loop {
        if open {
            match chunks.recv_timeout(POLL) {
                Ok(chunk) => bytes.extend_from_slice(&chunk),
                Err(RecvTimeoutError::Disconnected) => open = false,
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
        let status = child.try_wait().ok().flatten();
        if let Some(status) = status {
            // A process the child left behind may hold the pipe open.
            let exited_at = *exited_at.get_or_insert_with(Instant::now);
            if !open || exited_at.elapsed() >= TRAILING_OUTPUT {
                return Ok(Answer {
                    stdout: String::from_utf8_lossy(&bytes).into_owned(),
                    code: status.code().unwrap_or(-1),
                });
            }
        } else if !open {
            std::thread::sleep(Duration::from_micros(200));
        }
        if Instant::now() >= deadline || bytes.len() > MAX_ANSWER_BYTES {
            end(&mut child);
            return Err(Failure::Timeout);
        }
    }
}

fn read_in_background(stdout: Option<impl Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
    let (send, receive) = mpsc::channel();
    if let Some(mut stdout) = stdout {
        std::thread::spawn(move || {
            let mut chunk = [0_u8; 8192];
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(count) => {
                        if send.send(chunk[..count].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });
    }
    receive
}

fn end(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}
