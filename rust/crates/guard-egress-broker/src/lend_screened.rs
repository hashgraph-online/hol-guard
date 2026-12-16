//! The screened route's send (GSB-T072).
//!
//! A box that holds a leased secret value reaches a pinned host through the
//! broker's own TLS, so the known-secret filter reads each request before
//! any byte leaves. `lend::forward` has already refused one that carries a
//! leased value. Everything else goes on as the box wrote it: its own
//! headers, cookies and credentials included, with a fresh `Content-Length`
//! for the body the broker read, the way the tunnel this route replaces
//! would have carried it. Nothing is lent and nothing is classified here:
//! the request is the box's own, not one the broker vouches for.

use std::io::Write;

use crate::audit::{self, Event};
use crate::lend::{lent_head, Outgoing, Request};
use crate::policy::Refusal;
use crate::response_frame;
use crate::server::respond;
use crate::splice::copy_bounded;
use crate::terminate::{self, BoxTls};

pub(crate) fn send(box_tls: &mut BoxTls, request: &Request<'_>, body: &[u8]) -> Event {
    let Request {
        session,
        destination,
        head,
        ..
    } = *request;
    let deny = |box_tls: &mut BoxTls, refusal| {
        let _ = respond(box_tls, 502, refusal);
        audit::refusal_event(&session.id, refusal, Some(destination))
    };
    let host = terminate::host_header(destination, 443);
    let announced = announces_length(head, body);
    let outgoing = lent_head(
        head,
        &Outgoing {
            host: &host,
            authorization: None,
            length: announced.then_some(body.len()),
            strip_credentials: false,
            identity: false,
            signing: false,
            added: &[],
            exchange: None,
        },
    );
    let mut upstream = match terminate::upstream(request) {
        Ok(upstream) => upstream,
        Err(refusal) => return deny(box_tls, refusal),
    };
    let written = upstream
        .tls
        .write_all(&outgoing)
        .and_then(|()| upstream.tls.write_all(body))
        .and_then(|()| upstream.tls.flush());
    if written.is_err() {
        return deny(box_tls, Refusal::Upstream);
    }
    drop(outgoing);
    let framed = response_frame::response(&mut upstream.tls, head);
    let (received, _) = copy_bounded(&mut { framed }, box_tls, u64::MAX);
    Event {
        sent: (head.size + body.len()) as u64,
        received,
        ..upstream.through
    }
}

/// Whether the rebuilt head names a length. A request that sent one keeps
/// it, `Content-Length: 0` included: some servers refuse a body-carrying
/// method that names none.
fn announces_length(head: &crate::request::Head, body: &[u8]) -> bool {
    !body.is_empty()
        || head.has_body().unwrap_or(false)
        || head.values("content-length").next().is_some()
}

#[cfg(test)]
mod tests {
    use super::announces_length;
    use crate::request::parse_head;

    #[test]
    fn an_explicit_zero_length_is_kept() {
        let head = |text: &str| parse_head(text.as_bytes()).expect("head");
        let zero = head("POST /items HTTP/1.1\r\nHost: a.example\r\nContent-Length: 0\r\n\r\n");
        assert!(announces_length(&zero, b""));
        let none = head("GET /items HTTP/1.1\r\nHost: a.example\r\n\r\n");
        assert!(!announces_length(&none, b""));
        assert!(announces_length(&none, b"x"));
    }
}
