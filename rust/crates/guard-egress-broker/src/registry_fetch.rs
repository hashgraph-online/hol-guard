//! Downloads from a mediated package registry (GSB-T180).
//!
//! The broker admits a `GET` or `HEAD` and makes it upstream. Metadata, an
//! index page or a package document, is handed on as it arrives. An
//! artifact (a path that names a package and version) is read whole first:
//! the broker hashes its body and asks the session's package knowledge
//! whether it may pass. A held or blocked artifact never reaches the box,
//! not even in part, so an install fails before any of its code is on disk.
//!
//! The artifact is asked for with no content coding, so the bytes hashed
//! are the bytes a lockfile's integrity names. A response in a coding the
//! broker did not ask for, or one whose framing breaks, is refused.

use std::io::Write;

use time::OffsetDateTime;

use crate::audit::{self, Event};
use crate::lend::Request;
use crate::policy::Refusal;
use crate::registry_verdict::{
    npm_artifact, python_artifact, Artifact, Blocked, Decision, Hold, Integrity,
};
use crate::request::Head;
use crate::response_frame::{self, Part};
use crate::server::respond;
use crate::splice::copy_bounded;
use crate::terminate::{host_header, upstream, BoxTls};

/// The artifact a request path names, if any.
pub(crate) fn artifact(path: &str) -> Option<Artifact> {
    npm_artifact(path).or_else(|| python_artifact(path))
}

pub(crate) fn fetch(box_tls: &mut BoxTls, request: &Request<'_>) -> Event {
    let Request {
        session,
        destination,
        head,
        shared,
        ..
    } = *request;
    let deny = |box_tls: &mut BoxTls, status, refusal| {
        let _ = respond(box_tls, status, refusal);
        audit::refusal_event(&session.id, refusal, Some(destination))
    };
    let Some(packages) = session.context.packages.as_deref() else {
        return deny(box_tls, 502, Refusal::Upstream);
    };
    let download = matches!(head.method.as_str(), "GET" | "HEAD");
    if !download || !matches!(head.has_body(), Ok(false)) {
        return deny(box_tls, 403, Refusal::RegistryWrite);
    }
    let named = artifact(&head.target);
    let mut upstream = match upstream(request) {
        Ok(upstream) => upstream,
        Err(refusal) => return deny(box_tls, 502, refusal),
    };
    let outgoing = outgoing_head(head, &host_header(destination, 443), named.is_some());
    if upstream
        .tls
        .write_all(&outgoing)
        .and_then(|()| upstream.tls.flush())
        .is_err()
    {
        return deny(box_tls, 502, Refusal::Upstream);
    }
    let limit = shared.config.max_web_read_response;
    let mut framed = response_frame::response(&mut upstream.tls, head);
    let Some(artifact) = named else {
        let (received, _) = copy_bounded(&mut framed, box_tls, limit);
        drop(framed);
        return Event {
            sent: outgoing.len() as u64,
            received,
            ..upstream.through
        };
    };
    let Some(read) = read_whole(&mut framed, limit) else {
        drop(framed);
        return deny(box_tls, 502, Refusal::Upstream);
    };
    drop(framed);
    let through = Event {
        sent: outgoing.len() as u64,
        ..upstream.through
    };
    // Only a served artifact is judged: a redirect, a miss or an error
    // carries no package code.
    if read.status != Some(200) || head.method == "HEAD" {
        return hand_on(box_tls, &read.raw, through);
    }
    if read.coded {
        return deny(box_tls, 502, Refusal::Upstream);
    }
    let integrity = Integrity::of(&read.body);
    match packages.decide(&artifact, &integrity, OffsetDateTime::now_utc()) {
        Decision::Pass => hand_on(box_tls, &read.raw, through),
        Decision::Held(reason) => {
            packages.hold(&Hold {
                artifact,
                integrity: integrity.sha512,
                reason,
            });
            let _ = respond(box_tls, 403, Refusal::PackageHeld);
            Event {
                effect: Some("package-held"),
                refusal: Some(Refusal::PackageHeld.code()),
                received: read.raw.len() as u64,
                ..through
            }
        }
        Decision::Blocked(why) => {
            let _ = respond(box_tls, 403, Refusal::PackageBlocked);
            Event {
                effect: Some(match why {
                    Blocked::Verdict => "package-bad-verdict",
                    Blocked::PinMismatch => "package-pin-mismatch",
                }),
                refusal: Some(Refusal::PackageBlocked.code()),
                received: read.raw.len() as u64,
                ..through
            }
        }
    }
}

fn hand_on(box_tls: &mut BoxTls, raw: &[u8], through: Event) -> Event {
    let written = box_tls.write_all(raw).and_then(|()| box_tls.flush());
    Event {
        received: if written.is_ok() { raw.len() as u64 } else { 0 },
        ..through
    }
}

/// The request upstream, rebuilt from parsed parts. An artifact is asked
/// for with no content coding.
pub(crate) fn outgoing_head(head: &Head, host: &str, artifact: bool) -> Vec<u8> {
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\n",
        head.method, head.target
    );
    for (name, value) in head.forwarded_headers() {
        if name.eq_ignore_ascii_case("host")
            || (artifact && name.eq_ignore_ascii_case("accept-encoding"))
        {
            continue;
        }
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if artifact {
        out.push_str("Accept-Encoding: identity\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// One whole response: the bytes as received, the de-chunked body, the
/// final status and whether the final head names a content coding.
pub(crate) struct Whole {
    pub raw: Vec<u8>,
    pub body: Vec<u8>,
    pub status: Option<u16>,
    pub coded: bool,
}

/// Read a response through the end its framing names. `None` when it
/// outgrows `limit`, the read fails, or its chunk framing breaks.
pub(crate) fn read_whole<R: std::io::BufRead>(
    framed: &mut response_frame::Framed<R>,
    limit: u64,
) -> Option<Whole> {
    let mut whole = Whole {
        raw: Vec::new(),
        body: Vec::new(),
        status: None,
        coded: false,
    };
    let mut head = Vec::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let (count, part) = framed.read_part(&mut buffer).ok()?;
        if count == 0 {
            if part == Part::Payload {
                continue;
            }
            break;
        }
        let bytes = &buffer[..count];
        whole.raw.extend_from_slice(bytes);
        if whole.raw.len() as u64 > limit {
            return None;
        }
        match part {
            Part::Framing if whole.body.is_empty() => head.extend_from_slice(bytes),
            Part::Framing => {}
            Part::Payload | Part::Unframed => whole.body.extend_from_slice(bytes),
        }
    }
    if framed.broken() {
        return None;
    }
    let text = String::from_utf8_lossy(&head);
    // The final head is the last one; interim heads come first, and a
    // chunk-size line read before any body is not a head.
    let last = text
        .split("\r\n\r\n")
        .filter(|part| part.starts_with("HTTP/"))
        .last()
        .unwrap_or_default();
    let mut lines = last.lines();
    whole.status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok());
    whole.coded = lines.any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("content-encoding")
                && !value.trim().eq_ignore_ascii_case("identity")
                && !value.trim().is_empty()
        })
    });
    Some(whole)
}

#[cfg(test)]
#[path = "registry_fetch_tests.rs"]
mod tests;
