//! The writing half of a started browser's debugging pipe.
//!
//! A pipe write has no timeout of its own: a browser that stops reading would hold the writer,
//! and every connection behind it, for ever. One thread owns the pipe, and each sender waits for
//! its own command until a deadline that covers the queue and the write.

use std::io::{self, Write};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::time::Instant;

type Written = Sender<io::Result<()>>;

#[derive(Clone)]
pub(crate) struct PipeWriter(Sender<(Vec<u8>, Written)>);

impl PipeWriter {
    pub(crate) fn start(to_browser: impl Write + Send + 'static) -> io::Result<Self> {
        let (queue, commands) = channel();
        std::thread::Builder::new()
            .name("guard-browser-pipe-write".to_owned())
            .spawn(move || write_all(to_browser, &commands))?;
        Ok(Self(queue))
    }

    /// Waits until `command` is in the pipe. After an error the pipe may hold part of it.
    pub(crate) fn write(&self, command: Vec<u8>, deadline: Instant) -> io::Result<()> {
        let gone = || io::Error::new(io::ErrorKind::BrokenPipe, "the browser is gone");
        let (done, written) = channel();
        self.0.send((command, done)).map_err(|_| gone())?;
        written
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|error| match error {
                RecvTimeoutError::Timeout => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the browser stopped reading",
                )),
                RecvTimeoutError::Disconnected => Err(gone()),
            })
    }
}

/// Writes until every sender is gone or the pipe fails.
fn write_all(mut pipe: impl Write, commands: &Receiver<(Vec<u8>, Written)>) {
    while let Ok((command, done)) = commands.recv() {
        let written = pipe.write_all(&command).and_then(|()| pipe.flush());
        let failed = written.is_err();
        let _ = done.send(written);
        if failed {
            return;
        }
    }
}

#[cfg(test)]
#[path = "pipe_writer_tests.rs"]
mod tests;
