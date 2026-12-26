use std::io::{self, BufReader, Read};

use super::*;

/// Bytes a remote that keeps the connection open would send next, or that
/// belong to no response at all.
const AFTER: &[u8] = b"STILL-OPEN";

/// A remote that sends `bytes` and then never closes: a read past them fails
/// the test instead of blocking it.
struct Lingering<'a> {
    bytes: &'a [u8],
}

impl Read for Lingering<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(!self.bytes.is_empty(), "read past the end of the response");
        let count = self.bytes.len().min(buf.len());
        buf[..count].copy_from_slice(&self.bytes[..count]);
        self.bytes = &self.bytes[count..];
        Ok(count)
    }
}

/// Read `response` through [`Framed`] from a remote that never closes after
/// it, in reads of `step` bytes.
fn framed_lingering(response: &[u8], head_request: bool, step: usize) -> Vec<u8> {
    let mut framed = Framed::new(
        BufReader::with_capacity(7, Lingering { bytes: response }),
        head_request,
    );
    let mut out = Vec::new();
    let mut buffer = vec![0u8; step];
    loop {
        let count = framed.read(&mut buffer).unwrap();
        if count == 0 {
            return out;
        }
        out.extend_from_slice(&buffer[..count]);
    }
}

/// Read `bytes` through [`Framed`] from a remote that closes after them.
fn framed_closing(bytes: &[u8], head_request: bool) -> Vec<u8> {
    let mut out = Vec::new();
    Framed::new(BufReader::new(bytes), head_request)
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn with_after(response: &[u8]) -> Vec<u8> {
    [response, AFTER].concat()
}

#[test]
fn a_sized_response_ends_at_its_length_while_the_remote_stays_open() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello";
    for step in [1, 3, 4096] {
        assert_eq!(framed_lingering(response, false, step), response);
    }
    // The bytes after the response are never handed on.
    assert_eq!(framed_closing(&with_after(response), false), response);
}

#[test]
fn a_chunked_response_ends_after_its_last_chunk_and_trailers() {
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\nA\r\n0123456789\r\n0\r\nX-Trailer: 1\r\n\r\n";
    for step in [1, 2, 4096] {
        assert_eq!(framed_lingering(response, false, step), response);
    }
    assert_eq!(framed_closing(&with_after(response), false), response);
}

#[test]
fn interim_heads_pass_on_and_the_final_head_frames_the_body() {
    let response = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok";
    assert_eq!(framed_lingering(response, false, 4096), response);
}

#[test]
fn responses_with_no_body_end_at_their_head() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
    assert_eq!(framed_lingering(head, true, 4096), head);
    for status in ["204 No Content", "304 Not Modified"] {
        let response = format!("HTTP/1.1 {status}\r\nContent-Length: 10\r\n\r\n");
        assert_eq!(
            framed_lingering(response.as_bytes(), false, 4096),
            response.as_bytes()
        );
    }
    let empty = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(framed_lingering(empty, false, 4096), empty);
}

#[test]
fn a_response_it_cannot_frame_is_copied_until_the_remote_closes() {
    for head in [
        // No framing at all.
        "HTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.0 200 OK\r\n\r\n",
        // A coding other than chunked last.
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        // Lengths that disagree, or that do not parse.
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\n",
        // A switch of protocol.
        "HTTP/1.1 101 Switching Protocols\r\nContent-Length: 0\r\n\r\n",
        // Not an HTTP/1 status line.
        "SSH-2.0-remote\r\n",
    ] {
        let bytes = with_after(head.as_bytes());
        assert_eq!(framed_closing(&bytes, false), bytes, "{head}");
    }
}

#[test]
fn a_chunk_size_it_cannot_read_leaves_the_rest_to_the_close() {
    for size in ["+5", "zz", ""] {
        let bytes = with_after(
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size}\r\nhello\r\n0\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(framed_closing(&bytes, false), bytes, "{size}");
    }
}

#[test]
fn an_oversized_head_line_passes_on_whole_and_ends_at_the_close() {
    let mut bytes = b"HTTP/1.1 200 OK\r\nX-Long: ".to_vec();
    bytes.extend(std::iter::repeat_n(b'a', MAX_LINE * 2));
    bytes.extend_from_slice(b"\r\nContent-Length: 1\r\n\r\nx");
    let bytes = with_after(&bytes);
    assert_eq!(framed_closing(&bytes, false), bytes);
}

#[test]
fn a_remote_that_closes_early_ends_the_copy_with_what_it_sent() {
    let short = b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nonly-this";
    assert_eq!(framed_closing(short, false), short);
    let cut = b"HTTP/1.1 200 OK\r\nContent-Le";
    assert_eq!(framed_closing(cut, false), cut);
}
