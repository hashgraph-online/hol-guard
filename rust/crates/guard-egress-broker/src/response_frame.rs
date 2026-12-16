//! An upstream response that ends where its framing says it ends.
//!
//! The broker asks every upstream to close once it has answered, but a
//! remote may keep the connection open anyway. Copying until the remote
//! closes then holds the box's connection, and the audit record written
//! when it ends, until the idle limit, and every such request keeps one of
//! the box's few connections busy for that long.
//!
//! [`Framed`] passes the response through byte for byte and reports its end
//! once the framing its heads announce is complete: the announced length,
//! the last chunk and its trailers, or no body at all. Interim `1xx` heads
//! are passed on and the final head read after them. A response whose
//! framing it cannot read (no length, a coding other than `chunked` last,
//! a conflicting length, an oversized line) is copied until the remote
//! closes, as before, so framing can only end a copy early, never refuse
//! one.

use std::io::{self, BufRead, BufReader, Read};

use crate::request::Head;

/// The longest head, chunk-size or trailer line read as framing. A longer
/// line leaves the rest of the response to be copied until the remote
/// closes.
const MAX_LINE: usize = 64 * 1024;

/// Where the reader is in the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Reading a head's lines.
    Head(HeadScan),
    /// Passing on the bytes left of a body with an announced length.
    Body(u64),
    /// Reading a chunk-size line.
    ChunkSize,
    /// Passing on the bytes left of one chunk.
    ChunkData(u64),
    /// Reading the line break after a chunk's data.
    ChunkEnd,
    /// Reading trailer lines, through the empty line that ends them.
    Trailers,
    /// Copying until the remote closes.
    UntilClose,
    /// The response is complete.
    Done,
}

/// What a head has said about its body so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct HeadScan {
    status: Option<u16>,
    length: Option<u64>,
    chunked: bool,
    /// The head says something about its body this reader cannot follow.
    unframed: bool,
    /// The head names a content coding other than `identity`.
    coded: bool,
}

/// The longest `Location` a head may name and still be kept.
const MAX_LOCATION: usize = 2048;

/// A response read from `inner` that ends at the end of the response.
pub(crate) struct Framed<R> {
    inner: R,
    /// The request was a `HEAD`: no response to it has a body.
    head_request: bool,
    state: State,
    /// A framing line read but not yet handed on.
    pending: Vec<u8>,
    offset: usize,
    /// A body's chunk framing could not be read, and what follows is copied
    /// until the remote closes.
    broken: bool,
    /// The final head's status, once that head has ended.
    final_status: Option<u16>,
    /// Whether the final head names a content coding.
    coded: bool,
    /// The remote closed before the framing said the response ended.
    cut: bool,
    /// The `Location` of the head being read.
    reading_location: Option<String>,
    /// The final head's `Location`, once that head has ended.
    location: Option<String>,
}

/// What one read handed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Part {
    /// Head, chunk-size, chunk-end or trailer bytes.
    Framing,
    /// Body bytes, de-chunked.
    Payload,
    /// Bytes copied until the remote closes, whatever they are.
    Unframed,
}

/// The response to `request` read from `upstream`, ending where its framing
/// says rather than when the remote closes.
pub(crate) fn response<R: Read>(upstream: R, request: &Head) -> Framed<BufReader<R>> {
    Framed::new(
        BufReader::new(upstream),
        request.method.eq_ignore_ascii_case("HEAD"),
    )
}

impl<R: BufRead> Framed<R> {
    pub(crate) fn new(inner: R, head_request: bool) -> Self {
        Self {
            inner,
            head_request,
            state: State::Head(HeadScan::default()),
            pending: Vec::new(),
            offset: 0,
            broken: false,
            final_status: None,
            coded: false,
            reading_location: None,
            location: None,
            cut: false,
        }
    }

    /// The final head's status, read by the same rules that frame the
    /// response. `None` until a final head has ended.
    pub(crate) fn final_status(&self) -> Option<u16> {
        self.final_status
    }

    /// Whether the final head names a content coding other than `identity`.
    pub(crate) fn coded(&self) -> bool {
        self.coded
    }

    /// The final head's `Location`, if it named one with no control
    /// characters and of a bounded size.
    pub(crate) fn location(&self) -> Option<&str> {
        self.location.as_deref()
    }

    /// Whether the response ended where its framing said: a whole head, and
    /// a body of the announced length or a full chunk sequence. A body that
    /// ends only at close is never complete.
    pub(crate) fn complete(&self) -> bool {
        self.state == State::Done && !self.cut && !self.broken && self.final_status.is_some()
    }

    /// Whether a body's chunk framing broke: the bytes after it are not
    /// the body a client would read.
    pub(crate) fn broken(&self) -> bool {
        self.broken
    }

    /// Read one framing line into `pending`, then move on from it.
    fn framing_line(&mut self) -> io::Result<()> {
        let in_body = !matches!(self.state, State::Head(_));
        self.framing_line_in()?;
        self.broken |= in_body && self.state == State::UntilClose;
        Ok(())
    }

    fn framing_line_in(&mut self) -> io::Result<()> {
        self.pending.clear();
        self.offset = 0;
        let read = (&mut self.inner)
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut self.pending)?;
        if read == 0 {
            // The remote closed between lines: nothing more will come.
            self.cut = true;
            self.state = State::Done;
            return Ok(());
        }
        if !self.pending.ends_with(b"\n") {
            // An oversized line, or a close mid-line: hand on what came and
            // copy the rest, if any, until the remote closes.
            self.cut = true;
            self.state = if self.pending.len() >= MAX_LINE {
                State::UntilClose
            } else {
                State::Done
            };
            return Ok(());
        }
        let line = String::from_utf8_lossy(&self.pending)
            .trim_end_matches(['\r', '\n'])
            .to_owned();
        self.state = match self.state {
            State::Head(scan) => self.head_line(scan, &line),
            State::ChunkSize => chunk_size(&line),
            State::ChunkEnd if line.is_empty() => State::ChunkSize,
            State::Trailers if line.is_empty() => State::Done,
            State::Trailers => State::Trailers,
            _ => State::UntilClose,
        };
        Ok(())
    }

    /// The state after one line of a head.
    /// Keep the first `Location` header line's value. An empty one, or one
    /// too long or holding control characters, is not kept.
    fn keep_location(&mut self, line: &str) {
        let Some((name, value)) = line.split_once(':') else {
            return;
        };
        if !name.trim().eq_ignore_ascii_case("location") {
            return;
        }
        let value = value.trim();
        let plain = !value.is_empty()
            && value.len() <= MAX_LOCATION
            && !value.chars().any(char::is_control);
        if plain && self.reading_location.is_none() {
            self.reading_location = Some(value.to_owned());
        }
    }

    fn head_line(&mut self, mut scan: HeadScan, line: &str) -> State {
        let Some(status) = scan.status else {
            return match status_code(line) {
                Some(status) => State::Head(HeadScan {
                    status: Some(status),
                    ..scan
                }),
                None => State::UntilClose,
            };
        };
        if !line.is_empty() {
            header(&mut scan, line);
            self.keep_location(line);
            return State::Head(scan);
        }
        if (100..200).contains(&status) && status != 101 {
            // An interim answer: the final head follows.
            self.reading_location = None;
            return State::Head(HeadScan::default());
        }
        self.final_status = Some(status);
        self.coded = scan.coded;
        self.location = self.reading_location.take();
        if status == 101 {
            return State::UntilClose;
        }
        if self.head_request || status == 204 || status == 304 {
            return State::Done;
        }
        if scan.unframed {
            return State::UntilClose;
        }
        if scan.chunked {
            return State::ChunkSize;
        }
        match scan.length {
            Some(0) => State::Done,
            Some(length) => State::Body(length),
            None => State::UntilClose,
        }
    }
}

impl<R: BufRead> Framed<R> {
    /// One read, and what the bytes it handed on are. A read hands on bytes
    /// of one kind only.
    pub(crate) fn read_part(&mut self, buf: &mut [u8]) -> io::Result<(usize, Part)> {
        if buf.is_empty() {
            return Ok((0, Part::Framing));
        }
        loop {
            if self.offset < self.pending.len() {
                let count = (self.pending.len() - self.offset).min(buf.len());
                buf[..count].copy_from_slice(&self.pending[self.offset..self.offset + count]);
                self.offset += count;
                return Ok((count, Part::Framing));
            }
            match self.state {
                State::Done => return Ok((0, Part::Framing)),
                State::UntilClose => return Ok((self.inner.read(buf)?, Part::Unframed)),
                State::Body(left) | State::ChunkData(left) => {
                    let room = left.min(buf.len() as u64) as usize;
                    let count = self.inner.read(&mut buf[..room])?;
                    if count == 0 {
                        self.cut = true;
                        self.state = State::Done;
                        return Ok((0, Part::Payload));
                    }
                    let left = left - count as u64;
                    self.state = match (self.state, left) {
                        (State::Body(_), 0) => State::Done,
                        (State::Body(_), left) => State::Body(left),
                        (_, 0) => State::ChunkEnd,
                        (_, left) => State::ChunkData(left),
                    };
                    return Ok((count, Part::Payload));
                }
                State::Head(_) | State::ChunkSize | State::ChunkEnd | State::Trailers => {
                    self.framing_line()?;
                }
            }
        }
    }
}

impl<R: BufRead> Read for Framed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_part(buf).map(|(count, _)| count)
    }
}

/// The status code of a status line, when it is an HTTP/1 one.
fn status_code(line: &str) -> Option<u16> {
    let mut parts = line.split(' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 {
        return None;
    }
    code.parse().ok().filter(|code| (100..600).contains(code))
}

/// Note what one header line says about the body.
fn header(scan: &mut HeadScan, line: &str) {
    let Some((name, value)) = line.split_once(':') else {
        return;
    };
    let value = value.trim();
    match name.trim().to_ascii_lowercase().as_str() {
        // `parse` alone would also take a leading `+`.
        "content-length" => match value
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| value.parse::<u64>())
        {
            Some(Ok(length)) if scan.length.is_none_or(|seen| seen == length) => {
                scan.length = Some(length);
            }
            _ => scan.unframed = true,
        },
        "content-encoding" => {
            scan.coded |= !value.is_empty() && !value.eq_ignore_ascii_case("identity");
        }
        "transfer-encoding" => {
            let last = value.rsplit(',').next().unwrap_or_default().trim();
            if last.eq_ignore_ascii_case("chunked") {
                scan.chunked = true;
            } else {
                // A body coded some other way last ends only at close.
                scan.unframed = true;
            }
        }
        _ => {}
    }
}

/// The state after a chunk-size line.
fn chunk_size(line: &str) -> State {
    let size = line.split(';').next().unwrap_or_default().trim();
    // `from_str_radix` alone would also take a leading `+`.
    if size.is_empty() || !size.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return State::UntilClose;
    }
    match u64::from_str_radix(size, 16) {
        Ok(0) => State::Trailers,
        Ok(size) => State::ChunkData(size),
        Err(_) => State::UntilClose,
    }
}

#[cfg(test)]
#[path = "response_frame_tests.rs"]
mod tests;
