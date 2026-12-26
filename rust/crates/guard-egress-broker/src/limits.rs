//! Connection limits that keep one client from holding the whole broker.
//!
//! The listener's cap bounds every live connection. Two smaller caps sit
//! inside it: connections still sending their request head, which have not
//! named a session yet, and connections one session holds. A client that
//! opens connections and trickles bytes therefore fills only its own share,
//! and the head of each request must arrive within a fixed time.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// One place in a counted pool, given back when dropped.
pub(crate) struct Slot<'a>(&'a AtomicUsize);

impl<'a> Slot<'a> {
    /// Take a place if fewer than `cap` are taken.
    pub(crate) fn take(counter: &'a AtomicUsize, cap: usize) -> Option<Self> {
        counter
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |taken| {
                (taken < cap).then_some(taken + 1)
            })
            .ok()
            .map(|_| Slot(counter))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A reader that fails once `until` passes, however slowly the bytes come.
/// Each read waits no longer than what is left, and never longer than `idle`.
pub(crate) struct Deadline<'a> {
    stream: &'a TcpStream,
    until: Instant,
    idle: Duration,
}

impl<'a> Deadline<'a> {
    pub(crate) fn new(stream: &'a TcpStream, within: Duration, idle: Duration) -> Self {
        Deadline {
            stream,
            until: Instant::now() + within,
            idle,
        }
    }
}

impl Read for Deadline<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left.min(self.idle)))?;
        let mut stream = self.stream;
        // Waiting for the box to send is the client's time, not the broker's.
        crate::request_clock::waiting(|| stream.read(buffer))
    }
}

/// Writes go straight to the stream: only reads wait on the box.
impl Write for Deadline<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut stream = self.stream;
        stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut stream = self.stream;
        stream.flush()
    }
}

#[cfg(test)]
#[path = "limits_tests.rs"]
mod tests;

/// A socket whose reads and writes all end by `until`: each waits no longer
/// than what is left, so a peer that makes slow progress cannot stretch an
/// exchange past it. Used for a sign-in that must finish as a whole.
pub(crate) struct Budgeted {
    pub(crate) tcp: TcpStream,
    until: Instant,
}

impl Budgeted {
    pub(crate) fn new(tcp: TcpStream, within: Duration) -> Self {
        Budgeted {
            tcp,
            until: Instant::now() + within,
        }
    }

    fn left(&self) -> io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(left)
        }
    }
}

impl Read for Budgeted {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.tcp.set_read_timeout(Some(left))?;
        self.tcp.read(buffer)
    }
}

impl Write for Budgeted {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.tcp.set_write_timeout(Some(left))?;
        self.tcp.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}
