//! The Linux box's one route to the egress broker (GSB-T066).
//!
//! A Linux box runs in its own network namespace, which holds a loopback
//! interface and nothing else, so no address outside the box can be
//! reached. Its route to the broker is a Unix socket in the box's private
//! directory:
//!
//! - outside the box, the sink listens on that socket and connects each
//!   connection to the broker's loopback port ([`serve_host`]);
//! - inside the box, this executable, bound read-only into it, listens on
//!   the broker's port on the box's own loopback and connects each
//!   connection to the socket, then runs the command as its child
//!   ([`main`]).
//!
//! The box's proxy settings name `127.0.0.1:<port>`, which reaches the
//! broker through both relays. The relays copy bytes and decide nothing:
//! every connection still has to present the session's identity to the
//! broker, which applies its policy as it would to any other connection.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

/// The private mode this executable runs in inside a box.
pub(crate) use guard_command::restricted_pytest::EGRESS_FORWARD_VERB as VERB;
/// The socket's name in the box's private directory.
pub(crate) const SOCKET_NAME: &str = "egress.sock";
/// Live connections each relay carries; past it a connection is closed.
const MAX_CONNECTIONS: usize = 64;
const BUFFER: usize = 16 * 1024;
/// Exit code when the command could not be started, as `bwrap` reports it.
const START_FAILED: i32 = 1;

pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.first().map(String::as_str) == Some(VERB)
}

/// `egress-forward <port> <socket> -- <command…>`: listen on the box's
/// loopback, run the command, and exit with its status.
pub(crate) fn main(arguments: &[String]) -> i32 {
    let Some((port, socket, command)) = parse(arguments) else {
        eprintln!("egress-forward: invalid arguments");
        return START_FAILED;
    };
    // Without the listener the command still runs, with no network: the
    // proxy settings then name a port nothing answers on, as before the
    // broker existed.
    if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        let _ = spawn_relay(listener, move || UnixStream::connect(&socket));
    }
    run(&command)
}

fn parse(arguments: &[String]) -> Option<(u16, PathBuf, Vec<String>)> {
    let [verb, port, socket, separator, command @ ..] = arguments else {
        return None;
    };
    if verb != VERB || separator != "--" || command.is_empty() {
        return None;
    }
    let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
    let socket = PathBuf::from(socket);
    socket
        .is_absolute()
        .then_some((port, socket, command.to_vec()))
}

fn run(command: &[String]) -> i32 {
    let mut child = match std::process::Command::new(&command[0])
        .args(&command[1..])
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            eprintln!("egress-forward: execvp {}: {error}", command[0]);
            return START_FAILED;
        }
    };
    match child.wait() {
        Ok(status) => exit_code(status),
        Err(_) => START_FAILED,
    }
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .unwrap_or(START_FAILED)
}

/// Listen on `socket` and carry each connection to the broker's loopback
/// port, until the process exits. The socket is the caller's; it is created
/// owner-only and must not already exist.
pub(crate) fn serve_host(socket: &Path, broker_port: u16) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let listener = UnixListener::bind(socket)?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    spawn_relay(listener, move || {
        TcpStream::connect((Ipv4Addr::LOCALHOST, broker_port))
    })
}

/// Listen on `socket` and carry each connection to the Unix socket
/// `target`: in the strict provider's VM, the box's socket is served by VM
/// root and relayed to the broker socket the VM manager forwards from the
/// host. The socket is created owner-only and must not already exist.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn serve_socket(socket: &Path, target: PathBuf) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let listener = UnixListener::bind(socket)?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    spawn_relay(listener, move || UnixStream::connect(&target))
}

/// A listener the relay accepts on.
trait Accept: Send + 'static {
    type Stream: Stream;
    fn accept_one(&self) -> io::Result<Self::Stream>;
}

impl Accept for TcpListener {
    type Stream = TcpStream;
    fn accept_one(&self) -> io::Result<TcpStream> {
        self.accept().map(|(stream, _)| stream)
    }
}

impl Accept for UnixListener {
    type Stream = UnixStream;
    fn accept_one(&self) -> io::Result<UnixStream> {
        self.accept().map(|(stream, _)| stream)
    }
}

/// A connection the relay copies through.
trait Stream: Read + Write + Send + Sized + 'static {
    fn duplicate(&self) -> io::Result<Self>;
    fn close(&self, how: Shutdown);
}

impl Stream for TcpStream {
    fn duplicate(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn close(&self, how: Shutdown) {
        let _ = self.shutdown(how);
    }
}

impl Stream for UnixStream {
    fn duplicate(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn close(&self, how: Shutdown) {
        let _ = self.shutdown(how);
    }
}

fn spawn_relay<L, C, S>(listener: L, connect: C) -> io::Result<()>
where
    L: Accept,
    C: Fn() -> io::Result<S> + Send + Sync + 'static,
    S: Stream,
{
    let live = Arc::new(AtomicUsize::new(0));
    let connect = Arc::new(connect);
    thread::Builder::new()
        .name("guard-egress-relay".to_owned())
        .spawn(move || loop {
            let Ok(inbound) = listener.accept_one() else {
                continue;
            };
            let admitted = live
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                    (count < MAX_CONNECTIONS).then_some(count + 1)
                })
                .is_ok();
            if !admitted {
                inbound.close(Shutdown::Both);
                continue;
            }
            let (worker_live, connect) = (live.clone(), connect.clone());
            let spawned = thread::Builder::new()
                .name("guard-egress-conn".to_owned())
                .spawn(move || {
                    if let Ok(outbound) = connect() {
                        splice(inbound, outbound);
                    } else {
                        inbound.close(Shutdown::Both);
                    }
                    worker_live.fetch_sub(1, Ordering::SeqCst);
                });
            if spawned.is_err() {
                live.fetch_sub(1, Ordering::SeqCst);
            }
        })
        .map(drop)
}

/// Copy both ways until both directions end.
fn splice<A: Stream, B: Stream>(a: A, b: B) {
    let (Ok(a_reader), Ok(b_writer)) = (a.duplicate(), b.duplicate()) else {
        a.close(Shutdown::Both);
        b.close(Shutdown::Both);
        return;
    };
    let outbound = thread::Builder::new()
        .name("guard-egress-pump".to_owned())
        .spawn(move || pump(a_reader, b_writer));
    pump(b, a);
    if let Ok(handle) = outbound {
        let _ = handle.join();
    }
}

fn pump<F: Stream, T: Stream>(mut from: F, mut to: T) {
    let mut buffer = [0u8; BUFFER];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => {
                to.close(Shutdown::Write);
                return;
            }
            Ok(read) => {
                if to.write_all(&buffer[..read]).is_err() {
                    from.close(Shutdown::Both);
                    to.close(Shutdown::Both);
                    return;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                from.close(Shutdown::Both);
                to.close(Shutdown::Both);
                return;
            }
        }
    }
}

#[cfg(test)]
#[path = "contained_egress_forward_tests.rs"]
mod tests;
