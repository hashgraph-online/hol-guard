//! The relay between a box and its lent database (GSB-T222): statements
//! one way, each classified before it goes; answers the other way, passed on
//! whole messages so a held statement's error is read cleanly.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::database_lend::Upstream;
use crate::database_statement::{classify, StatementClass};
use crate::database_wire as wire;
use crate::session::Session;

/// How long the broker waits, once the box's side has ended, for the rest
/// of a database message it is partway through passing on.
const DRAIN: Duration = Duration::from_secs(5);

/// Pass statements one way and answers the other until either side ends
/// or a statement is held. Returns the bytes each way and the held class.
pub(crate) fn relay(
    stream: TcpStream,
    upstream: Upstream,
    session: &Session,
) -> (u64, u64, Option<StatementClass>) {
    let Ok(box_writer) = stream.try_clone() else {
        return (0, 0, None);
    };
    // A handle the answer worker does not lock: once the drain budget is
    // spent, shutting it ends a database read the worker is blocked in.
    let Ok(upstream_socket) = upstream.sock.try_clone() else {
        return (0, 0, None);
    };
    let upstream = Arc::new(Mutex::new(upstream));
    let box_writer = Arc::new(Mutex::new(box_writer));
    let stop = Arc::new(AtomicBool::new(false));
    let activity = Arc::new(Activity::new());
    let writers = Arc::new(AtomicUsize::new(0));
    let answers = {
        let (upstream, box_writer, stop) = (upstream.clone(), box_writer.clone(), stop.clone());
        let (activity, writers) = (activity.clone(), writers.clone());
        std::thread::spawn(move || {
            let received = answer(&upstream, &box_writer, &stop, &activity, &writers);
            // A database that hangs up ends the box's side too, unless the
            // broker is about to write why it held a statement.
            if !stop.load(Ordering::SeqCst) {
                if let Ok(writer) = box_writer.lock() {
                    let _ = writer.shutdown(Shutdown::Read);
                }
            }
            received
        })
    };
    let (sent, held) = statements(&stream, &upstream, session, &activity, &writers);
    stop.store(true, Ordering::SeqCst);
    // The drain budget starts now and covers everything left: a write to a
    // box that stopped reading, the broker's error and the upstream close.
    let until = Instant::now() + DRAIN;
    let left = || until.saturating_duration_since(Instant::now());
    while !answers.is_finished() && !left().is_zero() {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !answers.is_finished() {
        // A write blocked on the box ends when its socket does, and a read
        // blocked on the database when the database's does.
        let _ = stream.shutdown(Shutdown::Both);
        let _ = upstream_socket.shutdown(Shutdown::Both);
    }
    let (received, whole) = answers.join().unwrap_or((0, false));
    // The broker's error goes in only between the database's messages.
    let budget = left();
    if let (Some(class), true, false, Ok(mut writer)) =
        (held, whole, budget.is_zero(), box_writer.lock())
    {
        let text = format!(
            "HOL Guard held this statement ({}): only reads reach this database from the sandbox.",
            class.as_str()
        );
        let _ = writer.set_write_timeout(Some(budget));
        let _ = writer.write_all(&wire::error("FATAL", "42501", &text));
    }
    let _ = stream.shutdown(Shutdown::Both);
    if let Ok(mut upstream) = upstream.lock() {
        let budget = left().max(Duration::from_millis(1));
        let _ = upstream.sock.set_write_timeout(Some(budget));
        upstream.conn.send_close_notify();
        let _ = upstream.flush();
        let _ = upstream.sock.shutdown(Shutdown::Both);
    }
    (sent, received, held)
}

/// Copy `from` into `to` until end of stream or an error, counting what was
/// written. A read timeout ends the copy only when neither direction has
/// moved for `idle`: an exec streaming input while the engine is silent, or
/// the other way round, stays open.
pub(crate) fn carry(
    from: &mut impl Read,
    to: &mut impl Write,
    activity: &Activity,
    idle: Duration,
) -> u64 {
    let mut buffer = vec![0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return total,
            Ok(read) => {
                activity.touch();
                if to.write_all(&buffer[..read]).is_err() {
                    return total;
                }
                activity.touch();
                total += read as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && activity.quiet_for() < idle => {}
            Err(_) => return total,
        }
    }
}

/// When either side of a relayed connection last moved bytes.
pub(crate) struct Activity {
    start: Instant,
    last: AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Self {
        Activity {
            start: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    pub(crate) fn touch(&self) {
        let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        // Two sides touch this: one that sampled the clock earlier but
        // stores later must not move it back.
        self.last.fetch_max(now, Ordering::SeqCst);
    }

    pub(crate) fn quiet_for(&self) -> Duration {
        let last = Duration::from_millis(self.last.load(Ordering::SeqCst));
        self.start.elapsed().saturating_sub(last)
    }
}

/// The box's side of the relay. A read that times out while the database
/// is still answering waits again: a client reading a long result sends
/// nothing. Only a connection quiet both ways for the idle limit ends.
pub(crate) struct Patient<'a> {
    pub(crate) stream: &'a TcpStream,
    pub(crate) activity: &'a Activity,
    pub(crate) idle: Duration,
}

impl Read for Patient<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut stream = self.stream;
            match stream.read(buffer) {
                Ok(count) => {
                    self.activity.touch();
                    return Ok(count);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    // The next read waits only for what is left of the quiet
                    // interval, counted from the last byte either way.
                    let quiet = self.activity.quiet_for();
                    if quiet >= self.idle {
                        return Err(error);
                    }
                    self.stream.set_read_timeout(Some(self.idle - quiet))?;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Read the box's messages and pass on what may go.
fn statements(
    stream: &TcpStream,
    upstream: &Mutex<Upstream>,
    session: &Session,
    activity: &Activity,
    writers: &AtomicUsize,
) -> (u64, Option<StatementClass>) {
    let idle = stream
        .read_timeout()
        .ok()
        .flatten()
        .unwrap_or(Duration::from_secs(30));
    let mut reader = Patient {
        stream,
        activity,
        idle,
    };
    let mut sent = 0u64;
    loop {
        let (kind, body) = match wire::read_message(&mut reader, wire::MESSAGE_LIMIT) {
            Ok(message) => message,
            // A frame over the limit is never read, so what it says is
            // unknown: it is held, and the box is told why.
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return (sent, Some(StatementClass::Unknown));
            }
            Err(_) => return (sent, None),
        };
        if session.context.credentials.known().found_in(&body) {
            return (sent, Some(StatementClass::Unknown));
        }
        let class = match kind {
            b'Q' | b'P' => wire::statement(kind, &body).map_or(StatementClass::Unknown, classify),
            b'B' | b'D' | b'E' | b'C' | b'H' | b'S' | b'X' => StatementClass::Read,
            _ => StatementClass::Unknown,
        };
        if !class.lends() {
            return (sent, Some(class));
        }
        let message = wire::message(kind, &body);
        // Say a statement is waiting for the database, so the answer worker
        // stands aside: it re-locks the database after every short read, and
        // a mutex gives a waiter no turn on its own.
        writers.fetch_add(1, Ordering::SeqCst);
        let locked = upstream.lock();
        writers.fetch_sub(1, Ordering::SeqCst);
        let Ok(mut upstream) = locked else {
            return (sent, None);
        };
        if upstream
            .write_all(&message)
            .and_then(|()| upstream.flush())
            .is_err()
        {
            return (sent, None);
        }
        sent += message.len() as u64;
        if kind == b'X' {
            return (sent, None);
        }
    }
}

/// Pass the database's answers to the box, stopping on a message boundary
/// once `stop` is set so an error the broker adds is read whole. Once
/// stopped, a database that stalls mid-message is not waited on. Returns
/// the bytes passed and whether the stream ended between messages.
fn answer(
    upstream: &Mutex<Upstream>,
    box_writer: &Mutex<TcpStream>,
    stop: &AtomicBool,
    activity: &Activity,
    writers: &AtomicUsize,
) -> (u64, bool) {
    let mut frames = Frames::default();
    let mut buffer = vec![0u8; 16 * 1024];
    let mut received = 0u64;
    let mut stopped_at: Option<Instant> = None;
    loop {
        let whole = frames.at_boundary();
        // Once stopped, a read takes no more than the rest of the message in
        // progress, so the worker never passes the next boundary.
        let mut take = buffer.len();
        if stop.load(Ordering::SeqCst) {
            if whole {
                return (received, true);
            }
            let since = *stopped_at.get_or_insert_with(Instant::now);
            if since.elapsed() >= DRAIN {
                return (received, false);
            }
            take = frames.to_boundary().min(take);
        }
        while writers.load(Ordering::SeqCst) > 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let read = match upstream.lock() {
            Ok(mut upstream) => upstream.read(&mut buffer[..take]),
            Err(_) => return (received, whole),
        };
        let mut count = match read {
            Ok(0) => return (received, whole),
            Ok(count) => count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return (received, whole),
        };
        // A stop that came while this read was in flight still holds the
        // boundary: bytes past it are not passed on.
        let fed = if take == buffer.len() && stop.load(Ordering::SeqCst) {
            if whole {
                return (received, true);
            }
            frames.feed_to_boundary(&buffer[..count]).map(|taken| {
                count = taken;
            })
        } else {
            frames.feed(&buffer[..count])
        };
        if fed.is_none() {
            return (received, false);
        }
        let Ok(mut writer) = box_writer.lock() else {
            return (received, false);
        };
        if writer.write_all(&buffer[..count]).is_err() {
            return (received, false);
        }
        activity.touch();
        received += count as u64;
    }
}

/// Where the database's answer stream is between messages.
#[derive(Default)]
pub(crate) struct Frames {
    header: [u8; 5],
    have: usize,
    remaining: usize,
}

impl Frames {
    pub(crate) fn feed(&mut self, mut bytes: &[u8]) -> Option<()> {
        while !bytes.is_empty() {
            if self.remaining > 0 {
                let take = self.remaining.min(bytes.len());
                self.remaining -= take;
                bytes = &bytes[take..];
                continue;
            }
            self.header[self.have] = bytes[0];
            self.have += 1;
            bytes = &bytes[1..];
            if self.have == 5 {
                let length = u32::from_be_bytes([
                    self.header[1],
                    self.header[2],
                    self.header[3],
                    self.header[4],
                ]) as usize;
                self.remaining = length.checked_sub(4)?;
                self.have = 0;
            }
        }
        Some(())
    }

    /// Feed `bytes` up to the end of the message in progress, and say how
    /// many that took.
    pub(crate) fn feed_to_boundary(&mut self, bytes: &[u8]) -> Option<usize> {
        let mut taken = 0;
        while taken < bytes.len() && !(taken > 0 && self.at_boundary()) {
            let step = self.to_boundary().min(bytes.len() - taken);
            self.feed(&bytes[taken..taken + step])?;
            taken += step;
        }
        Some(taken)
    }

    /// The most bytes that can be passed without crossing the end of the
    /// message in progress: the rest of its body, or of its header, whose
    /// length is not known until the header is whole.
    pub(crate) fn to_boundary(&self) -> usize {
        if self.remaining > 0 {
            self.remaining
        } else {
            5 - self.have
        }
    }

    pub(crate) fn at_boundary(&self) -> bool {
        self.have == 0 && self.remaining == 0
    }
}
