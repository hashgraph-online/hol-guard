//! Byte copying between two sockets with fixed buffers and an idle limit.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub const BUFFER: usize = 16 * 1024;

/// When either direction of one tunnel last moved a byte.
pub struct Activity {
    start: Instant,
    /// Milliseconds after `start`.
    last: AtomicU64,
}

impl Default for Activity {
    fn default() -> Self {
        Activity {
            start: Instant::now(),
            last: AtomicU64::new(0),
        }
    }
}

impl Activity {
    fn touch(&self) {
        let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.fetch_max(now, Ordering::Relaxed);
    }

    fn quiet_for(&self) -> Duration {
        let last = Duration::from_millis(self.last.load(Ordering::Relaxed));
        self.start.elapsed().saturating_sub(last)
    }
}

/// Copy both ways until both sides finish. Returns the bytes sent from `box`
/// to `upstream` and from `upstream` back. The caller sets read timeouts on
/// both sockets. The tunnel ends when neither direction has moved a byte for
/// that long: a read timeout on a direction that is quiet while the other
/// still carries data does not end it.
pub fn splice(box_side: TcpStream, upstream: TcpStream) -> (u64, u64) {
    let (Ok(box_reader), Ok(upstream_writer)) = (box_side.try_clone(), upstream.try_clone()) else {
        let _ = box_side.shutdown(Shutdown::Both);
        let _ = upstream.shutdown(Shutdown::Both);
        return (0, 0);
    };
    let activity = Arc::new(Activity::default());
    let shared = activity.clone();
    let outbound = thread::Builder::new()
        .name("guard-broker-splice".to_owned())
        .spawn(move || pump(box_reader, upstream_writer, &shared));
    let received = pump(upstream, box_side, &activity);
    let sent = match outbound {
        Ok(handle) => handle.join().unwrap_or(0),
        Err(_) => 0,
    };
    (sent, received)
}

/// Copy `from` into `to` until end of stream. A clean end half-closes `to`;
/// an error, or a read timeout when the whole tunnel has been quiet for the
/// timeout, closes both sockets so the other direction stops too.
pub fn pump(mut from: TcpStream, mut to: TcpStream, activity: &Activity) -> u64 {
    let mut buffer = [0u8; BUFFER];
    let mut total = 0u64;
    loop {
        match from.read(&mut buffer) {
            Ok(0) => {
                let _ = to.shutdown(Shutdown::Write);
                return total;
            }
            Ok(read) => {
                activity.touch();
                if to.write_all(&buffer[..read]).is_err() {
                    break;
                }
                activity.touch();
                total += read as u64;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                    && from
                        .read_timeout()
                        .ok()
                        .flatten()
                        .is_some_and(|idle| activity.quiet_for() < idle) =>
            {
                continue
            }
            Err(_) => break,
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
    total
}

/// Copy at most `limit` bytes from a reader to a writer. Returns the bytes
/// copied and whether the limit cut the copy short.
pub fn copy_bounded(from: &mut impl Read, to: &mut impl Write, limit: u64) -> (u64, bool) {
    let mut buffer = [0u8; BUFFER];
    let mut total = 0u64;
    loop {
        let room = limit.saturating_sub(total);
        if room == 0 {
            return (total, true);
        }
        let want = usize::try_from(room).unwrap_or(BUFFER).min(BUFFER);
        match from.read(&mut buffer[..want]) {
            Ok(0) => return (total, false),
            Ok(read) => {
                if to.write_all(&buffer[..read]).is_err() {
                    return (total, false);
                }
                total += read as u64;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return (total, false),
        }
    }
}

#[cfg(test)]
#[path = "splice_tests.rs"]
mod tests;
