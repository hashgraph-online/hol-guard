//! The small amount of HTTP/1.1 the relay speaks: reading a request head, answering with a short
//! status or a JSON body, and fetching a discovery document from the browser.

use std::io::{self, Read, Write};
use std::net::TcpStream;

use crate::caps::HANDSHAKE_HEAD_BYTES;
use crate::discovery::MAX_DISCOVERY_BYTES;

/// Reads from `stream` until `parse` accepts a complete head, returning its value and any bytes
/// read past the head. Fails once the buffer reaches the handshake cap or the peer closes.
pub(crate) fn read_head<T, E>(
    stream: &mut TcpStream,
    mut parse: impl FnMut(&[u8]) -> Result<Option<(T, usize)>, E>,
) -> io::Result<Result<(T, Vec<u8>), E>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 2048];
    loop {
        match parse(&buf) {
            Ok(Some((value, used))) => return Ok(Ok((value, buf.split_off(used)))),
            Ok(None) => {}
            Err(error) => return Ok(Err(error)),
        }
        if buf.len() >= HANDSHAKE_HEAD_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
        }
        let room = (HANDSHAKE_HEAD_BYTES - buf.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..room])?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

/// Answers with a status and no body, then closes.
pub(crate) fn status(stream: &mut TcpStream, code: u16, reason: &str) {
    let head =
        format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.flush();
}

/// Answers with a JSON body, then closes.
pub(crate) fn json(stream: &mut TcpStream, body: &[u8]) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Fetches `path` from the browser's HTTP endpoint at `host`. Only a 200 answer with a body under
/// the discovery cap is returned; redirects, chunked bodies and anything else are refused.
pub(crate) fn fetch(stream: &mut TcpStream, host: &str, path: &str) -> io::Result<Vec<u8>> {
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let head = read_head(stream, parse_response)?;
    let ((code, length), mut body) = head.map_err(|()| invalid("malformed discovery answer"))?;
    if code != 200 {
        return Err(invalid("discovery answer was not 200"));
    }
    if let Some(length) = length {
        // A declared length is read exactly, so a browser that keeps the connection open
        // after the body does not hold the relay until it closes.
        if body.len() < length {
            let start = body.len();
            body.resize(length, 0);
            stream.read_exact(&mut body[start..]).map_err(|error| {
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    invalid("discovery answer was cut short")
                } else {
                    error
                }
            })?;
        }
        body.truncate(length);
        return Ok(body);
    }
    let limit = MAX_DISCOVERY_BYTES + 1;
    let mut rest = Vec::new();
    Read::take(&mut *stream, limit as u64).read_to_end(&mut rest)?;
    body.extend_from_slice(&rest);
    if body.len() > MAX_DISCOVERY_BYTES {
        return Err(invalid("discovery answer too large"));
    }
    Ok(body)
}

/// A response head's status and declared length, and the bytes the head used.
type ResponseHead = ((u16, Option<usize>), usize);

/// The status and declared length of a response head.
fn parse_response(buf: &[u8]) -> Result<Option<ResponseHead>, ()> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    let used = match response.parse(buf) {
        Ok(httparse::Status::Complete(used)) => used,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err(()),
    };
    let code = response.code.ok_or(())?;
    let mut length = None;
    for header in response.headers.iter() {
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(());
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            let text = std::str::from_utf8(header.value).map_err(|_| ())?;
            let value: usize = text.trim().parse().map_err(|_| ())?;
            if value > MAX_DISCOVERY_BYTES || length.is_some_and(|known| known != value) {
                return Err(());
            }
            length = Some(value);
        }
    }
    Ok(Some(((code, length), used)))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}
