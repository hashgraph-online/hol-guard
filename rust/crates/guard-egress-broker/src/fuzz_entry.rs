//! Entry points that feed fuzzer bytes to the broker's parsers (GSB-T231).
//!
//! Every function here reads bytes a box controls: an HTTP or proxy request
//! head, a smart-HTTP git push or advertisement, a database client's startup
//! and messages, and a container engine request. Each only parses and
//! classifies. None opens a connection, writes a file or starts a process, so
//! a campaign cannot have an effect outside its own process. The runtime
//! crate's `fuzz_entry` module wraps these for the targets in `rust/fuzz`.

use std::io::{self, Cursor, Read, Write};

use crate::{container_policy, database_statement, database_wire, outbox_wire, request};

/// A request head as the broker's listener reads it, plain or `CONNECT`,
/// then the header questions every route asks of it.
pub fn http_head(data: &[u8]) {
    let mut reader = Cursor::new(data);
    let Ok((head, _rest)) = request::read_head(&mut reader) else {
        return;
    };
    let _ = head.single("host");
    let _ = head.single("content-length");
    let _ = head.has_body();
    let _ = head.forwarded_headers();
    let _ = head.values("transfer-encoding").count();
}

/// A smart-HTTP push body and a ref advertisement, read the way the outbox
/// reads them. The first byte picks which half of the input is the remote's
/// report, so the report parser sees bytes the push did not consume.
pub fn git_transport(data: &[u8]) {
    let Some((split, rest)) = data.split_first() else {
        return;
    };
    let middle = usize::from(*split) * rest.len() / 256;
    let (push_bytes, report) = rest.split_at(middle);
    if let Some(push) = outbox_wire::read_push(push_bytes) {
        let _ = push
            .updates
            .iter()
            .filter(|update| update.deletes() || update.creates())
            .count();
        let _ = outbox_wire::accepted_refs(&push, report);
        let _ = outbox_wire::refusal_report(&push, "fuzz");
    }
    for service in ["git-receive-pack", "git-upload-pack"] {
        if let Some(advertised) = outbox_wire::read_advertisement(rest, service) {
            let _ = advertised.head_id();
        }
    }
}

/// A database client's side of the connection: the startup exchange, then
/// messages up to a small limit, each statement classified.
pub fn database_protocol(data: &[u8]) {
    let mut stream = Replay {
        input: Cursor::new(data),
    };
    if !matches!(database_wire::read_startup(&mut stream), Ok(Some(_))) {
        let _ = database_statement::classify(data);
        return;
    }
    for _ in 0..64 {
        let Ok((kind, body)) = database_wire::read_message(&mut stream, 64 * 1024) else {
            return;
        };
        if let Some(text) = database_wire::statement(kind, &body) {
            let _ = database_statement::classify(text);
        }
    }
}

/// A container engine request: the first line is the method and target, the
/// rest is the body the policy reads.
pub fn container_request(data: &[u8]) {
    let (line, body) = match data.iter().position(|byte| *byte == b'\n') {
        Some(end) => (&data[..end], &data[end + 1..]),
        None => (data, &[][..]),
    };
    let Ok(line) = std::str::from_utf8(line) else {
        return;
    };
    let (method, target) = line.split_once(' ').unwrap_or((line, "/"));
    let inside = |path: &str| path.starts_with("/workspace/");
    let _ = container_policy::decide(method, target, body, "fuzz-session", &inside);
}

/// A stream that replays the input and drops whatever the parser answers.
struct Replay<'a> {
    input: Cursor<&'a [u8]>,
}

impl Read for Replay<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.input.read(buffer)
    }
}

impl Write for Replay<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
