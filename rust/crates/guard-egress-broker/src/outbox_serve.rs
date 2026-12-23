//! The outbox's HTTP face to the box (GSB-T090, T094).
//!
//! Two kinds of request reach here. A push to a code-host remote, which the
//! credential route hands over instead of refusing it. And every smart-HTTP
//! request to `outbox.hol-guard.invalid`, the name a local remote is rewritten to in
//! the box's git configuration: its ref advertisements and fetches are
//! served from the repository with git's own programs, and its pushes go
//! through the outbox like any other.

use std::io::{self, Read, Write};

use crate::audit::{self, Event};
use crate::lend;
use crate::outbox::{self, Answer, Outbox, MAX_ADVERTISEMENT, MAX_PUSH};
use crate::outbox_remote::{PinnedRemote, Service, Transport};
use crate::outbox_wire::{read_push, write_pkt};
use crate::policy::Refusal;
use crate::request::Head;
use crate::server::respond;
use crate::terminate::BoxTls;

/// The largest fetch negotiation the outbox reads for a local remote.
const MAX_NEGOTIATION: usize = 8 * 1024 * 1024;
/// The most a compressed negotiation may expand to.
const MAX_NEGOTIATION_DECODED: u64 = 64 * 1024 * 1024;

/// What a request to a remote asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Call<'a> {
    /// `GET <repo>/info/refs?service=<service>`
    Advertise(&'a str, Service),
    /// `POST <repo>/<service>`
    Rpc(&'a str, Service),
}

/// Split a smart-HTTP request into its repository path and call.
pub(crate) fn call<'a>(method: &str, target: &'a str) -> Option<Call<'a>> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let service = |name: &str| match name {
        "git-upload-pack" => Some(Service::UploadPack),
        "git-receive-pack" => Some(Service::ReceivePack),
        _ => None,
    };
    match method {
        "GET" => {
            let repository = path.strip_suffix("/info/refs")?;
            let name = query.strip_prefix("service=")?;
            Some(Call::Advertise(repository, service(name)?))
        }
        "POST" if query.is_empty() => {
            let (repository, name) = path.rsplit_once('/')?;
            Some(Call::Rpc(repository, service(name)?))
        }
        _ => None,
    }
}

/// The receive-pack advertisement of a code-host remote, read with the lent
/// credential. A push needs it before it sends anything; when the remote
/// does not answer it, the outbox cannot judge the push, so it is refused
/// as a held effect.
///
/// The credential reads only the repositories the workspace's remotes
/// name. Another repository on the host gets an advertisement with no
/// refs, written here: the box's git then sends its whole push, which the
/// outbox holds as a push to a foreign remote.
pub(crate) fn https_advertise(
    box_tls: &mut BoxTls,
    request: &lend::Request<'_>,
    outbox: &Outbox,
    repository: &str,
) -> Event {
    let lend::Request {
        shared,
        session,
        destination,
        name,
        route,
        ..
    } = *request;
    let transport = Transport {
        shared,
        session,
        program: outbox.git(),
    };
    let known = session.context.credentials.known();
    let refs = outbox.https(name, repository).and_then(|(remote, pinned)| {
        if !pinned {
            return Some(empty_advertisement());
        }
        let response = transport
            .advertise(&remote.remote, Service::ReceivePack)
            .ok()?;
        (response.status == 200)
            .then(|| response.read_screened(MAX_ADVERTISEMENT, known))
            .flatten()
    });
    let Some(refs) = refs else {
        let _ = respond(box_tls, 403, Refusal::HeldEffect);
        return audit::held_unknown_event(&session.id, Some(destination));
    };
    let answer = Answer {
        status: 200,
        content_type: Some(format!(
            "application/x-{}-advertisement",
            Service::ReceivePack.name()
        )),
        body: refs,
        class: None,
        digest: None,
    };
    let received = write_answer(box_tls, &answer).unwrap_or(0);
    audit::event(&session.id, route, Some(destination), 0, received)
}

/// A receive-pack advertisement with no refs, for a repository the outbox
/// does not read.
fn empty_advertisement() -> Vec<u8> {
    let service = Service::ReceivePack.name();
    let mut body = Vec::new();
    write_pkt(&mut body, format!("# service={service}\n").as_bytes());
    body.extend_from_slice(b"0000");
    let capabilities = "report-status side-band-64k quiet ofs-delta delete-refs";
    write_pkt(
        &mut body,
        format!("{} capabilities^{{}}\0{capabilities}\n", "0".repeat(40)).as_bytes(),
    );
    body.extend_from_slice(b"0000");
    body
}

/// A push to a code-host remote on the credential route.
pub(crate) fn https_push(
    box_tls: &mut BoxTls,
    request: &lend::Request<'_>,
    outbox: &Outbox,
    repository: &str,
    rest: &[u8],
) -> Event {
    let lend::Request {
        shared,
        session,
        destination,
        name,
        route,
        head,
    } = *request;
    let body = match push_body(box_tls, head, rest) {
        Ok(body) => body,
        Err(refusal) => {
            let _ = respond(box_tls, 400, refusal);
            return audit::refusal_event(&session.id, refusal, Some(destination));
        }
    };
    let Some((remote, pinned)) = outbox.https(name, repository) else {
        let _ = respond(box_tls, 400, Refusal::BadRequest);
        return audit::refusal_event(&session.id, Refusal::BadRequest, Some(destination));
    };
    if read_push(&body).is_none() {
        // What the outbox cannot read it cannot judge.
        let _ = respond(box_tls, 403, Refusal::HeldEffect);
        return audit::held_unknown_event(&session.id, Some(destination));
    }
    let transport = Transport {
        shared,
        session,
        program: outbox.git(),
    };
    let sent = body.len() as u64;
    let answer = outbox::push(outbox, &transport, &remote, pinned, body);
    let received = write_answer(box_tls, &answer).unwrap_or(0);
    let mut event = audit::event(&session.id, route, Some(destination), sent, received);
    event.effect = answer.class.map(|class| class.id());
    event
}

/// A request to a local remote under the outbox's own host name.
pub(crate) fn local(box_tls: &mut BoxTls, request: &lend::Request<'_>, rest: &[u8]) -> Event {
    let lend::Request {
        shared,
        session,
        destination,
        route,
        head,
        ..
    } = *request;
    let deny = |box_tls: &mut BoxTls, status, refusal| {
        let _ = respond(box_tls, status, refusal);
        audit::refusal_event(&session.id, refusal, Some(destination))
    };
    let Some(outbox) = session.context.outbox.as_deref() else {
        return deny(box_tls, 502, Refusal::Upstream);
    };
    let Some(call) = call(&head.method, &head.target) else {
        return deny(box_tls, 400, Refusal::BadRequest);
    };
    let (Call::Advertise(repository, _) | Call::Rpc(repository, _)) = call;
    let Some(remote) = repository
        .strip_prefix('/')
        .and_then(|r| r.strip_suffix(".git"))
        .and_then(|id| outbox.local(id))
    else {
        let answer = Answer::plain(404, "Repository not found.\n");
        let _ = write_answer(box_tls, &answer);
        return audit::refusal_event(&session.id, Refusal::BadRequest, Some(destination));
    };
    let transport = Transport {
        shared,
        session,
        program: outbox.git(),
    };
    let (sent, received, effect) = match call {
        Call::Advertise(_, service) => (0, advertise(box_tls, &transport, remote, service), None),
        Call::Rpc(_, Service::UploadPack) => {
            let body = match negotiation(box_tls, head, rest) {
                Ok(body) => body,
                Err(refusal) => return deny(box_tls, 400, refusal),
            };
            let sent = body.len() as u64;
            (sent, fetch(box_tls, &transport, remote, body), None)
        }
        Call::Rpc(_, Service::ReceivePack) => {
            let body = match push_body(box_tls, head, rest) {
                Ok(body) => body,
                Err(refusal) => return deny(box_tls, 400, refusal),
            };
            if read_push(&body).is_none() {
                let _ = respond(box_tls, 403, Refusal::HeldEffect);
                return audit::held_unknown_event(&session.id, Some(destination));
            }
            let sent = body.len() as u64;
            let answer = outbox::push(outbox, &transport, remote, true, body);
            let received = write_answer(box_tls, &answer).unwrap_or(0);
            (sent, received, answer.class.map(|class| class.id()))
        }
    };
    let mut event = audit::event(&session.id, route, Some(destination), sent, received);
    event.effect = effect;
    event
}

fn advertise(
    box_tls: &mut BoxTls,
    transport: &Transport<'_>,
    remote: &PinnedRemote,
    service: Service,
) -> u64 {
    let known = transport.session.context.credentials.known();
    let refs = transport
        .advertise(&remote.remote, service)
        .ok()
        .and_then(|response| response.read_screened(MAX_ADVERTISEMENT, known));
    let answer = match refs {
        Some(refs) => {
            let mut body = Vec::with_capacity(refs.len() + 64);
            write_pkt(
                &mut body,
                format!("# service={}\n", service.name()).as_bytes(),
            );
            body.extend_from_slice(b"0000");
            body.extend_from_slice(&refs);
            Answer {
                status: 200,
                content_type: Some(format!("application/x-{}-advertisement", service.name())),
                body,
                class: None,
                digest: None,
            }
        }
        None => Answer::plain(404, "Repository not found.\n"),
    };
    write_answer(box_tls, &answer).unwrap_or(0)
}

/// A fetch from a local remote. The pack streams back as git writes it.
fn fetch(
    box_tls: &mut BoxTls,
    transport: &Transport<'_>,
    remote: &PinnedRemote,
    body: Vec<u8>,
) -> u64 {
    let Ok(mut response) = transport.call(&remote.remote, Service::UploadPack, body) else {
        return write_answer(
            box_tls,
            &Answer::plain(502, "Guard could not read the remote.\n"),
        )
        .unwrap_or(0);
    };
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-result\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
    if box_tls.write_all(head.as_bytes()).is_err() {
        return 0;
    }
    // A lent value in the stream ends it there: the box's git sees a cut
    // pack and fails the fetch.
    let known = transport.session.context.credentials.known();
    known.screened_copy(&mut response.body, box_tls).0
}

/// A push body: identity encoding only, up to [`MAX_PUSH`].
fn push_body(box_tls: &mut BoxTls, head: &Head, rest: &[u8]) -> Result<Vec<u8>, Refusal> {
    if head
        .values("content-encoding")
        .any(|v| !v.trim().eq_ignore_ascii_case("identity"))
    {
        return Err(Refusal::RequestBody);
    }
    read(box_tls, head, rest, MAX_PUSH)
}

/// A fetch negotiation, gzip decoded when git compressed it.
fn negotiation(box_tls: &mut BoxTls, head: &Head, rest: &[u8]) -> Result<Vec<u8>, Refusal> {
    let raw = read(box_tls, head, rest, MAX_NEGOTIATION)?;
    let encodings: Vec<String> = head
        .values("content-encoding")
        .map(|v| v.trim().to_ascii_lowercase())
        .collect();
    match encodings
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["identity"] => Ok(raw),
        ["gzip"] | ["x-gzip"] => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&raw[..])
                .take(MAX_NEGOTIATION_DECODED + 1)
                .read_to_end(&mut out)
                .map_err(|_| Refusal::RequestBody)?;
            if out.len() as u64 > MAX_NEGOTIATION_DECODED {
                return Err(Refusal::RequestBody);
            }
            Ok(out)
        }
        _ => Err(Refusal::RequestBody),
    }
}

fn read(box_tls: &mut BoxTls, head: &Head, rest: &[u8], max: usize) -> Result<Vec<u8>, Refusal> {
    let announced = head.has_body()?;
    if announced && lend::expects_continue(head) && lend::continue_box(box_tls).is_err() {
        return Err(Refusal::BadRequest);
    }
    lend::read_body_within(head, announced, rest, box_tls, max)
}

/// Write `answer` as a whole response; the bytes written.
pub(crate) fn write_answer(out: &mut impl Write, answer: &Answer) -> io::Result<u64> {
    let reason = match answer.status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "Status",
    };
    let mut head = format!("HTTP/1.1 {} {reason}\r\n", answer.status);
    if let Some(kind) = &answer.content_type {
        if kind.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            head.push_str(&format!("Content-Type: {kind}\r\n"));
        }
    }
    if let (Some(class), Some(digest)) = (answer.class, &answer.digest) {
        head.push_str(&format!(
            "X-Guard-Effect-Class: {}\r\nX-Guard-Effect: {digest}\r\n",
            class.id()
        ));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
        answer.body.len()
    ));
    out.write_all(head.as_bytes())?;
    out.write_all(&answer.body)?;
    out.flush()?;
    Ok((head.len() + answer.body.len()) as u64)
}

#[cfg(test)]
#[path = "outbox_serve_tests.rs"]
mod tests;
