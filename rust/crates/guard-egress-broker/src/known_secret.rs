//! The known-secret filter (GSB-T085).
//!
//! The broker knows the exact value of every credential it lends. A request
//! the broker reads that carries one of those values, in plain text or a
//! common encoding, is refused whatever its route: the credential leaves the
//! host only inside the header the broker itself adds, to the host it was
//! lent for.
//!
//! The match is exact, never a heuristic. Each value is registered in these
//! forms: the bytes themselves, lower- and upper-case hex, percent-encoding
//! of every reserved byte, and standard and URL-safe base64 at each of the
//! three byte alignments a value can have inside a longer encoded text (so a
//! value inside `user:value` Basic credentials is found too). A form shorter
//! than [`MIN_FORM`] bytes is not registered, so a short value cannot refuse
//! ordinary traffic by accident.

use std::io::{Read, Write};

use base64::Engine;
use zeroize::Zeroizing;

use crate::request::Head;

/// The shortest value the filter registers, and the shortest form of one.
pub const MIN_FORM: usize = 8;

/// The registered forms of every lent value. Held only in the broker.
#[derive(Default)]
pub struct KnownSecrets {
    forms: Vec<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for KnownSecrets {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KnownSecrets")
            .field("forms", &self.forms.len())
            .finish()
    }
}

impl KnownSecrets {
    /// Register `value` in every form. A value shorter than [`MIN_FORM`] is
    /// skipped and the call answers `false`.
    pub fn register(&mut self, value: &[u8]) -> bool {
        if value.len() < MIN_FORM {
            return false;
        }
        let mut forms: Vec<Zeroizing<Vec<u8>>> = vec![
            Zeroizing::new(value.to_vec()),
            Zeroizing::new(hex::encode(value).into_bytes()),
            Zeroizing::new(hex::encode_upper(value).into_bytes()),
            Zeroizing::new(percent_encoded(value)),
        ];
        for engine in [
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            for lead in 0..3 {
                if let Some(form) = aligned_base64(engine, value, lead) {
                    forms.push(form);
                }
            }
        }
        for form in forms {
            if form.len() >= MIN_FORM && !self.forms.iter().any(|known| **known == *form) {
                self.forms.push(form);
            }
        }
        true
    }

    pub fn is_empty(&self) -> bool {
        self.forms.is_empty()
    }

    /// Whether `bytes` carries any registered form. Text with percent escapes
    /// is also read with them decoded, so an escape in either case, or a
    /// value only partly escaped, is found as the value itself.
    pub fn found_in(&self, bytes: &[u8]) -> bool {
        if self.forms.iter().any(|form| contains(bytes, form)) {
            return true;
        }
        percent_decoded(bytes)
            .is_some_and(|decoded| self.forms.iter().any(|form| contains(&decoded, form)))
    }

    /// How many bytes of text one registered form can span, escaped: the
    /// window a reader keeps between reads so a form split across them is
    /// still found.
    pub(crate) fn span(&self) -> usize {
        self.forms.iter().map(|form| form.len()).max().unwrap_or(0) * 3
    }

    /// Copy `from` into `to`, stopping before any registered form would pass.
    /// The end of each read that could start a form is held back until the
    /// next read shows the form is absent, so a form split across reads is
    /// still caught. Returns the bytes written and whether a form was found.
    pub fn screened_copy(&self, from: &mut impl Read, to: &mut impl Write) -> (u64, bool) {
        let hold = self.span().saturating_sub(1);
        let mut window: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        let mut chunk = Zeroizing::new(vec![0u8; 16 * 1024]);
        let mut total = 0u64;
        loop {
            let read = match from.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            window.extend_from_slice(&chunk[..read]);
            if self.found_in(&window) {
                return (total, true);
            }
            let release = window.len().saturating_sub(hold);
            if to.write_all(&window[..release]).is_err() {
                return (total, false);
            }
            total += release as u64;
            window.drain(..release);
        }
        // What is left was checked with everything before it.
        if to.write_all(&window).and_then(|()| to.flush()).is_ok() {
            total += window.len() as u64;
        }
        (total, false)
    }

    /// Whether a request head carries any registered form: in its target,
    /// or in any header's name or value.
    pub fn found_in_head(&self, head: &Head) -> bool {
        !self.is_empty()
            && (self.found_in(head.target.as_bytes())
                || head.headers.iter().any(|(name, value)| {
                    self.found_in(name.as_bytes()) || self.found_in(value.as_bytes())
                }))
    }

    /// Whether the text `reader` yields carries any registered form, reading
    /// at most `limit` bytes. A form split across two reads is still found:
    /// each read is checked with the end of the one before it. An error, or
    /// more than `limit` bytes, answers `None`.
    pub fn found_in_stream(&self, reader: &mut impl Read, limit: u64) -> Option<bool> {
        let keep = self.span();
        let mut window: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        let mut chunk = Zeroizing::new(vec![0u8; 16 * 1024]);
        let mut total = 0u64;
        loop {
            let read = match reader.read(&mut chunk) {
                Ok(0) => return Some(false),
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            };
            total += read as u64;
            if total > limit {
                return None;
            }
            window.extend_from_slice(&chunk[..read]);
            if self.found_in(&window) {
                return Some(true);
            }
            let drop = window.len().saturating_sub(keep.saturating_sub(1));
            window.drain(..drop);
        }
    }
}

/// Every byte outside the unreserved set as `%XX`, the way a client puts a
/// value into a query string or a form body.
fn percent_encoded(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() * 3);
    for &byte in value {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte);
        } else {
            out.extend_from_slice(format!("%{byte:02X}").as_bytes());
        }
    }
    out
}

/// `bytes` with every `%XX` escape (either case) decoded, or `None` when it
/// holds no escape. A `%` that starts no escape stays as it is.
fn percent_decoded(bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !bytes.contains(&b'%') {
        return None;
    }
    let hex = |byte: u8| (byte as char).to_digit(16);
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut index = 0;
    while index < bytes.len() {
        let escape = (bytes[index] == b'%')
            .then(|| bytes.get(index + 1).copied().and_then(hex))
            .flatten()
            .zip(bytes.get(index + 2).copied().and_then(hex));
        match escape {
            Some((high, low)) => {
                out.push((high * 16 + low) as u8);
                index += 3;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    Some(out)
}

/// The part of a base64 text that `value` alone decides when `lead` bytes
/// of anything come before it: the characters the lead bytes touch and the
/// last character, which the bytes after the value touch, are cut off.
fn aligned_base64(
    engine: &base64::engine::GeneralPurpose,
    value: &[u8],
    lead: usize,
) -> Option<Zeroizing<Vec<u8>>> {
    let mut padded = Zeroizing::new(vec![0u8; lead]);
    padded.extend_from_slice(value);
    let encoded = Zeroizing::new(engine.encode(padded.as_slice()).into_bytes());
    let skip = if lead == 0 { 0 } else { lead + 1 };
    let bits = padded.len() * 8;
    let end = if bits % 6 == 0 {
        encoded.len()
    } else {
        encoded.len() - 1
    };
    (end > skip).then(|| Zeroizing::new(encoded[skip..end].to_vec()))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return false;
    };
    if haystack.len() < needle.len() {
        return false;
    }
    let last_start = haystack.len() - needle.len();
    let mut index = 0;
    while index <= last_start {
        match haystack[index..=last_start]
            .iter()
            .position(|&byte| byte == first)
        {
            None => return false,
            Some(offset) => {
                let start = index + offset;
                if &haystack[start + 1..start + needle.len()] == rest {
                    return true;
                }
                index = start + 1;
            }
        }
    }
    false
}

#[cfg(test)]
#[path = "known_secret_tests.rs"]
mod tests;
