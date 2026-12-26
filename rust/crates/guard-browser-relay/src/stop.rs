//! Closes a driver's connection once its browser session is stopped (BPN-T070) or over (BPN-T098).

use std::io;
use std::net::TcpStream;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::Duration;

use crate::hang_up::hang_up;

/// Whether the session was stopped or has ended. It is asked on the watch's own thread.
pub type StopCheck = dyn Fn() -> bool + Send + Sync;

/// How often an open connection asks.
const EVERY: Duration = Duration::from_millis(300);

/// Watches one connection until it is dropped.
pub(crate) struct StopWatch {
    _ended: Sender<()>,
}

impl StopWatch {
    /// Starts watching: both `sockets` close soon after `stopped` first answers true.
    pub(crate) fn start(stopped: Arc<StopCheck>, sockets: [&TcpStream; 2]) -> io::Result<Self> {
        let sockets = [sockets[0].try_clone()?, sockets[1].try_clone()?];
        let (sender, ended) = channel();
        std::thread::Builder::new()
            .name("guard-browser-stop".to_owned())
            .spawn(move || {
                while ended.recv_timeout(EVERY) == Err(RecvTimeoutError::Timeout) {
                    if stopped() {
                        for socket in &sockets {
                            hang_up(socket);
                        }
                        return;
                    }
                }
            })?;
        Ok(Self { _ended: sender })
    }
}
