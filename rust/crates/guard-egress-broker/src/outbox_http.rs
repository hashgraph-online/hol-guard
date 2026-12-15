//! Reading a remote's HTTP/1.1 answer for the outbox (GSB-T092).
//!
//! The head is bounded; the body streams, framed by `Content-Length`,
//! chunked encoding or the end of the connection.

use std::io::{self, BufRead, BufReader, Read};

use crate::outbox_remote::Response;
use crate::policy::Refusal;

const MAX_RESPONSE_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_CHUNK_LINE: usize = 1024;

/// Read a response head and frame its body.
pub(crate) fn read_response(stream: Box<dyn Read>) -> Result<Response, Refusal> {
    let mut reader = BufReader::new(stream);
    let mut used = 0usize;
    let status_line = head_line(&mut reader, &mut used)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .filter(|code| (100..600).contains(code))
        .ok_or(Refusal::Upstream)?;
    if !version.starts_with("HTTP/1.") {
        return Err(Refusal::Upstream);
    }
    let mut length: Option<u64> = None;
    let mut chunked = false;
    let mut gzip = false;
    let mut content_type = None;
    for _ in 0..=MAX_HEADERS {
        let line = head_line(&mut reader, &mut used)?;
        if line.is_empty() {
            let framed: Box<dyn Read> = if chunked {
                Box::new(Chunked::new(reader))
            } else if let Some(length) = length {
                Box::new(reader.take(length))
            } else {
                Box::new(UntilClose(reader))
            };
            let body: Box<dyn Read> = if gzip {
                Box::new(flate2::read::GzDecoder::new(framed))
            } else {
                framed
            };
            return Ok(Response {
                status,
                content_type,
                body,
            });
        }
        let (name, value) = line.split_once(':').ok_or(Refusal::Upstream)?;
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                let parsed: u64 = value.parse().map_err(|_| Refusal::Upstream)?;
                if length.is_some_and(|seen| seen != parsed) {
                    return Err(Refusal::Upstream);
                }
                length = Some(parsed);
            }
            "transfer-encoding" => {
                let lower = value.to_ascii_lowercase();
                match lower.as_str() {
                    "chunked" => chunked = true,
                    "identity" => {}
                    _ => return Err(Refusal::Upstream),
                }
            }
            "content-encoding" => match value.to_ascii_lowercase().as_str() {
                "gzip" | "x-gzip" => gzip = true,
                "identity" => {}
                _ => return Err(Refusal::Upstream),
            },
            "content-type" => content_type = Some(value.to_owned()),
            _ => {}
        }
    }
    Err(Refusal::Upstream)
}

fn head_line(reader: &mut impl BufRead, used: &mut usize) -> Result<String, Refusal> {
    let mut line = Vec::new();
    let limit = MAX_RESPONSE_HEAD.saturating_sub(*used) as u64;
    reader
        .take(limit)
        .read_until(b'\n', &mut line)
        .map_err(|_| Refusal::Upstream)?;
    *used += line.len();
    let text = line
        .strip_suffix(b"\n")
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .ok_or(Refusal::Upstream)?;
    String::from_utf8(text.to_vec()).map_err(|_| Refusal::Upstream)
}

/// A body that ends when the server closes. A TLS peer that closes without
/// its close notice has still ended the body.
struct UntilClose<R>(R);

impl<R: Read> Read for UntilClose<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
            other => other,
        }
    }
}

/// A chunked body, decoded as it is read.
pub(crate) struct Chunked<R> {
    inner: R,
    left: u64,
    done: bool,
}

impl<R: BufRead> Chunked<R> {
    pub(crate) fn new(inner: R) -> Self {
        Chunked {
            inner,
            left: 0,
            done: false,
        }
    }

    fn line(&mut self) -> io::Result<String> {
        let mut line = Vec::new();
        (&mut self.inner)
            .take(MAX_CHUNK_LINE as u64)
            .read_until(b'\n', &mut line)?;
        let text = line
            .strip_suffix(b"\r\n")
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        String::from_utf8(text.to_vec()).map_err(|_| io::ErrorKind::InvalidData.into())
    }
}

impl<R: BufRead> Read for Chunked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            let line = self.line()?;
            let size = line.split(';').next().unwrap_or_default().trim();
            if size.is_empty() || size.len() > 12 || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let size = u64::from_str_radix(size, 16)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            if size == 0 {
                for _ in 0..32 {
                    if self.line()?.is_empty() {
                        self.done = true;
                        return Ok(0);
                    }
                }
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.left = size;
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buf[..want])?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= read as u64;
        if self.left == 0 {
            let mut end = [0u8; 2];
            self.inner.read_exact(&mut end)?;
            if &end != b"\r\n" {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(read)
    }
}
