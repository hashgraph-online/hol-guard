//! Whole messages in and out of one socket of a relayed connection.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::caps::{CONNECTION_BUFFER_BYTES, MESSAGE_BYTES};
use crate::frame::{decode, encode, new_mask, Sender};
use crate::hang_up::hang_up;
use crate::message::{to_frame, Message, Reassembler};

const READ_CHUNK: usize = 64 * 1024;

#[derive(Debug)]
pub(crate) enum Stop {
    /// The peer went away or a socket failed.
    Closed,
    /// The peer broke the protocol; send this close status first.
    Protocol(u16),
}

impl From<io::Error> for Stop {
    fn from(_: io::Error) -> Self {
        Self::Closed
    }
}

/// Reads whole messages from one side, charging every buffered byte to the connection's budget.
pub(crate) struct Reader {
    stream: TcpStream,
    sender: Sender,
    buf: Vec<u8>,
    reassembler: Reassembler,
    budget: Arc<AtomicUsize>,
    charged: usize,
}

impl Reader {
    pub(crate) fn new(
        stream: TcpStream,
        leftover: Vec<u8>,
        sender: Sender,
        budget: Arc<AtomicUsize>,
    ) -> Self {
        let mut reader = Self {
            stream,
            sender,
            buf: leftover,
            reassembler: Reassembler::new(MESSAGE_BYTES),
            budget,
            charged: 0,
        };
        let _ = reader.charge();
        reader
    }

    /// The socket it reads, for another thread to shut down.
    pub(crate) fn socket(&self) -> io::Result<TcpStream> {
        self.stream.try_clone()
    }

    /// Lets a read wait until something arrives. Windows keeps the limit for each handle of a
    /// socket, so clearing it on a clone leaves this one as it was.
    pub(crate) fn wait_without_limit(&self) -> io::Result<()> {
        self.stream.set_read_timeout(None)
    }

    pub(crate) fn next(&mut self) -> Result<Message, Stop> {
        let mut chunk = vec![0_u8; READ_CHUNK];
        loop {
            match decode(&self.buf, self.sender, MESSAGE_BYTES) {
                Ok(Some((frame, used))) => {
                    self.buf.drain(..used);
                    let pushed = self.reassembler.push(frame);
                    self.charge()?;
                    match pushed {
                        Ok(Some(message)) => return Ok(message),
                        Ok(None) => continue,
                        Err(error) => return Err(Stop::Protocol(error.close_code())),
                    }
                }
                Ok(None) => {}
                Err(error) => return Err(Stop::Protocol(error.close_code())),
            }
            let read = self.stream.read(&mut chunk)?;
            if read == 0 {
                return Err(Stop::Closed);
            }
            self.buf.extend_from_slice(&chunk[..read]);
            self.charge()?;
        }
    }

    /// Moves this reader's share of the connection budget to what it holds now.
    fn charge(&mut self) -> Result<(), Stop> {
        let held = self.buf.len() + self.reassembler.buffered();
        if held >= self.charged {
            self.budget.fetch_add(held - self.charged, Ordering::SeqCst);
        } else {
            self.budget.fetch_sub(self.charged - held, Ordering::SeqCst);
        }
        self.charged = held;
        if self.budget.load(Ordering::SeqCst) > CONNECTION_BUFFER_BYTES {
            return Err(Stop::Protocol(1009));
        }
        Ok(())
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.budget.fetch_sub(self.charged, Ordering::SeqCst);
    }
}

/// A shared writer for one side. Frames toward the browser are masked.
#[derive(Clone)]
pub(crate) struct Writer {
    stream: Arc<Mutex<TcpStream>>,
    masked: bool,
}

impl Writer {
    /// Every message leaves at once. Otherwise the system holds a small one, such as a reply sent
    /// right after an event, until the peer acknowledges the last: about 40 ms on each command.
    pub(crate) fn new(stream: TcpStream, masked: bool) -> Self {
        let _ = stream.set_nodelay(true);
        Self {
            stream: Arc::new(Mutex::new(stream)),
            masked,
        }
    }

    pub(crate) fn send(&self, message: &Message) -> io::Result<()> {
        let mask = if self.masked {
            Some(new_mask().map_err(|_| io::Error::other("no randomness for a mask"))?)
        } else {
            None
        };
        let bytes = encode(&to_frame(message), mask);
        let mut stream = lock(&self.stream);
        stream.write_all(&bytes)?;
        stream.flush()
    }

    pub(crate) fn close(&self, code: u16) {
        let _ = self.send(&Message::Close(Some(code)));
    }

    pub(crate) fn shutdown(&self) {
        hang_up(&lock(&self.stream));
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
