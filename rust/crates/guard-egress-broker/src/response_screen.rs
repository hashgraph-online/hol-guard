//! The screen on a response to a request the broker lent a credential to,
//! or reads to learn from (GSB-T085).
//!
//! A remote that echoes the request's `Authorization` must not hand the
//! credential to the box. The response passes through byte for byte, and
//! is read twice as it does: as the bytes on the wire, and as the body a
//! client reads once it removes the chunk framing. A lent value split by a
//! chunk boundary is whole only in the second reading, so the bytes that
//! could start one are held back until the body that follows shows it is
//! absent. A body whose chunk framing breaks is cut off there: past it, the
//! broker cannot tell what a client would read.

use std::io::{self, BufRead, BufReader, Read, Write};

use zeroize::Zeroizing;

use crate::code_host_lend;
use crate::known_secret::KnownSecrets;
use crate::policy::Refusal;
use crate::response_frame::{Framed, Part};

/// The most bytes of response heads read before a lent response streams.
pub(crate) const MAX_RESPONSE_HEADS: usize = 64 * 1024;
/// The most bytes held back at once: the screen's window and the framing
/// read after it. Trailers without end past it cut the response off.
const MAX_HELD: usize = 1024 * 1024;

/// Send `framed` on to `to` through the screen. With `checked`, the heads
/// are read first and a coding the screen cannot read is refused before any
/// byte reaches the box. With `learned`, a whole `200` answer's body goes to
/// it. Returns the bytes sent and whether the screen stopped the copy.
pub(crate) fn relay<R: BufRead>(
    framed: Framed<R>,
    to: &mut impl Write,
    known: &KnownSecrets,
    checked: bool,
    learned: Option<impl FnOnce(&[u8])>,
) -> Result<(u64, bool), Refusal> {
    let mut screened = Screened::new(framed, known);
    let (sent, stopped) = if checked {
        let mut reader = BufReader::new(&mut screened);
        let heads = checked_heads(&mut reader)?;
        let mut reader = io::Cursor::new(heads).chain(reader);
        match learned {
            Some(learned) => code_host_lend::relay(&mut reader, to, known, learned),
            None => known.screened_copy(&mut reader, to),
        }
    } else {
        match learned {
            Some(learned) => code_host_lend::relay(&mut screened, to, known, learned),
            None => known.screened_copy(&mut screened, to),
        }
    };
    Ok((sent, stopped || screened.found))
}

/// A framed response whose body is screened as a client would read it.
/// Reading it yields the response's own bytes; a lent value in the body
/// ends it with an error before any byte of the value is yielded.
pub(crate) struct Screened<'k, R> {
    framed: Framed<R>,
    known: &'k KnownSecrets,
    /// Body bytes held back so a value split across reads is still found.
    hold: usize,
    /// Bytes read and not yet yielded.
    held: Zeroizing<Vec<u8>>,
    /// Whether each held byte is body.
    body: Vec<bool>,
    /// The latest body bytes, read together.
    window: Zeroizing<Vec<u8>>,
    /// How many held bytes the screen has cleared.
    cleared: usize,
    chunk: Zeroizing<Vec<u8>>,
    ended: bool,
    pub(crate) found: bool,
}

impl<'k, R: BufRead> Screened<'k, R> {
    pub(crate) fn new(framed: Framed<R>, known: &'k KnownSecrets) -> Self {
        Screened {
            framed,
            known,
            hold: known.span().saturating_sub(1),
            held: Zeroizing::new(Vec::new()),
            body: Vec::new(),
            window: Zeroizing::new(Vec::new()),
            cleared: 0,
            chunk: Zeroizing::new(vec![0u8; 16 * 1024]),
            ended: false,
            found: false,
        }
    }

    /// The end of what may be yielded: everything before the latest `hold`
    /// body bytes. Framing before the first held body byte goes too.
    fn clear_point(&self) -> usize {
        let mut kept = 0;
        for (index, &body) in self.body.iter().enumerate().rev() {
            if body {
                kept += 1;
                if kept > self.hold {
                    return index + 1;
                }
            }
        }
        self.body
            .iter()
            .position(|&body| body)
            .unwrap_or(self.body.len())
    }
}

impl<R: BufRead> Read for Screened<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.found {
                return Err(io::Error::other("a lent value in the response"));
            }
            if self.cleared > 0 && !buf.is_empty() {
                let count = self.cleared.min(buf.len());
                buf[..count].copy_from_slice(&self.held[..count]);
                self.held.drain(..count);
                self.body.drain(..count);
                self.cleared -= count;
                return Ok(count);
            }
            if self.ended || buf.is_empty() {
                return Ok(0);
            }
            let (read, part) = self.framed.read_part(&mut self.chunk)?;
            if read == 0 {
                // Everything held was screened with all that came before it.
                self.ended = true;
                self.cleared = self.held.len();
                continue;
            }
            // The line that broke the framing is not yielded either.
            if self.framed.broken() {
                return Err(io::Error::other("the response's chunk framing broke"));
            }
            let is_body = part != Part::Framing;
            self.held.extend_from_slice(&self.chunk[..read]);
            self.body.extend(std::iter::repeat_n(is_body, read));
            if is_body {
                self.window.extend_from_slice(&self.chunk[..read]);
                if self.known.found_in(&self.window) {
                    self.found = true;
                    continue;
                }
                let drop = self.window.len().saturating_sub(self.hold);
                self.window.drain(..drop);
            }
            self.cleared = self.clear_point();
            if self.held.len() - self.cleared > MAX_HELD {
                return Err(io::Error::other(
                    "the response's framing outgrew the screen",
                ));
            }
        }
    }
}

/// A lent request's response heads, through the final one. Refused when a
/// head names a content coding, or a transfer coding besides `chunked`,
/// that the screen cannot read, or when the heads do not end in bounds.
pub(crate) fn checked_heads(reader: &mut impl BufRead) -> Result<Vec<u8>, Refusal> {
    let mut heads = Vec::new();
    loop {
        let start = heads.len();
        response_head(reader, &mut heads).ok_or(Refusal::Upstream)?;
        let text = String::from_utf8_lossy(&heads[start..]);
        let mut lines = text.lines();
        let status = lines.next().unwrap_or_default();
        let interim = status
            .split(' ')
            .nth(1)
            .is_some_and(|code| code.len() == 3 && code.starts_with('1') && code != "101");
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let readable: &[&str] = match name.trim().to_ascii_lowercase().as_str() {
                "content-encoding" => &["identity"],
                "transfer-encoding" => &["chunked", "identity"],
                _ => continue,
            };
            let unreadable = value
                .split(',')
                .map(|token| token.trim().to_ascii_lowercase())
                .any(|token| !token.is_empty() && !readable.contains(&token.as_str()));
            if unreadable {
                return Err(Refusal::Upstream);
            }
        }
        if !interim {
            return Ok(heads);
        }
    }
}

/// Append one response head, through its blank line, to `heads`. `None`
/// when the stream ends first or the heads outgrow their bound.
fn response_head(reader: &mut impl BufRead, heads: &mut Vec<u8>) -> Option<()> {
    loop {
        let before = heads.len();
        let room = MAX_RESPONSE_HEADS.checked_sub(before)?;
        (&mut *reader)
            .take(room as u64)
            .read_until(b'\n', heads)
            .ok()?;
        let line = &heads[before..];
        if !line.ends_with(b"\n") {
            return None;
        }
        if line == b"\r\n" || line == b"\n" {
            return Some(());
        }
    }
}

#[cfg(test)]
#[path = "response_screen_tests.rs"]
mod tests;
