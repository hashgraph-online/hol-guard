//! The credential route (GSB-T081, T085).
//!
//! The broker has terminated the box's TLS to a host it holds a credential
//! for and read one request head. The family's rule decides the rest:
//!
//! - a request the family lends to (a git fetch) goes upstream with every
//!   credential header the box sent removed and the broker's own added;
//! - a held effect (a git push) is refused in the box, unless a saved answer
//!   covers a class a pack or the unknown rule holds (GSB-T111);
//! - anything else goes upstream as the box sent it, with no credential;
//!   on a repository host it meets the web-read rule and its bound first.
//!
//! Every request also gets an effect class (GSB-T101). A cloud action pack
//! that matches the request can hold what the family would lend, and a
//! request no rule names is `unknown`, which is held here (GSB-T102).
//!
//! The body is read whole, up to a bound, so the known-secret filter sees it
//! before any byte leaves, and it is sent on with a fresh `Content-Length`
//! rather than the box's framing. The response streams back unchanged,
//! except that a response to a lent request is screened as it streams and
//! cut off before a lent value would reach the box.

use std::io::{self, BufRead, BufReader, Read, Write};

use guard_contracts::CredentialFamilyV1;
use zeroize::Zeroizing;

use crate::audit::{self, Event};
use crate::code_host;
use crate::code_host_lend;
use crate::credential::{family_use, git_use, Use};
use crate::effect_release;
use crate::exchange::Exchanges;
use crate::host::{Destination, Host};
use crate::http_effect::{self, CredentialRequest};
use crate::known_secret::KnownSecrets;
use crate::outbox_remote::Service;
use crate::outbox_serve::{self, Call};
use crate::policy::{Refusal, Route};
use crate::request::Head;
use crate::response_frame;
use crate::response_screen;
use crate::server::{respond, Shared};
use crate::session::Session;
use crate::splice::copy_bounded;
use crate::terminate::{self, BoxTls};

/// The largest request body the route reads. A fetch negotiation stays far
/// below it; git sends a larger one chunked, which is read the same way.
pub(crate) const MAX_BODY: usize = 8 * 1024 * 1024;
/// The most a compressed body may expand to while the filter reads it.
const MAX_DECODED: u64 = 64 * 1024 * 1024;
/// The most wire bytes a chunked body may take, framing included: size
/// lines, extensions, line ends and trailers on top of the payload.
const MAX_CHUNKED_WIRE: usize = MAX_BODY + MAX_BODY / 8;
const MAX_LINE: usize = 1024;
const MAX_TRAILERS: usize = 32;
/// Headers the broker never forwards on this route: the box's framing,
/// which the broker replaces, and its `Expect`, which the broker answers.
const REFRAMED: &[&str] = &["host", "content-length", "transfer-encoding", "expect"];
/// Headers that carry a credential; removed before the broker adds its own.
const CREDENTIAL_HEADERS: &[&str] = &["authorization", "cookie"];

pub(crate) struct Request<'a> {
    pub shared: &'a Shared,
    pub session: &'a Session,
    pub destination: &'a Destination,
    pub name: &'a str,
    pub route: &'a Route,
    pub head: &'a Head,
}

pub(crate) fn forward(box_tls: &mut BoxTls, request: &Request<'_>, rest: &[u8]) -> Event {
    let Request {
        session,
        destination,
        name,
        head,
        ..
    } = *request;
    let deny = |box_tls: &mut BoxTls, status, refusal| {
        let _ = respond(box_tls, status, refusal);
        audit::refusal_event(&session.id, refusal, Some(destination))
    };
    let held = |box_tls: &mut BoxTls, effect: &'static str| Event {
        effect: Some(effect),
        ..deny(box_tls, 403, Refusal::HeldEffect)
    };
    let credentials = &session.context.credentials;
    // A repository remote with nothing lent is read here too, under the git
    // rule, so a push to it meets the outbox or the held-effect refusal.
    let lent = credentials.lent(&destination.host);
    // A host the gate binds a workspace secret to, with nothing lent: the
    // request goes on as the box sent it, with each placeholder exchanged.
    // A push is still a push: the binding never lets one past the outbox or
    // the held-effect refusal a remote with nothing bound would meet.
    let exchanges = &session.context.exchanges;
    let exchanged = lent.is_none() && exchanges.binds(&destination.host);
    let early = match lent {
        Some(lent) => family_use(lent, &head.method, &head.target),
        None => match git_use(&head.method, &head.target) {
            Use::Held => Some(Use::Held),
            _ if exchanged => Some(Use::Lend),
            usage => Some(usage),
        },
    };
    if lent.is_none_or(|lent| lent.family() == CredentialFamilyV1::GitHttps) {
        if let Some(outbox) = session.context.outbox.as_deref() {
            match outbox_serve::call(&head.method, &head.target) {
                Some(Call::Rpc(repository, Service::ReceivePack)) => {
                    return outbox_serve::https_push(box_tls, request, outbox, repository, rest);
                }
                // The refs a push starts from; the advertisement changes nothing.
                Some(Call::Advertise(repository, Service::ReceivePack)) => {
                    return outbox_serve::https_advertise(box_tls, request, outbox, repository);
                }
                _ => {}
            }
        }
    }
    let classify = |usage: Use, body: &[u8]| {
        let request = CredentialRequest {
            // Nothing lent: the git rule read the request, so it is judged as one.
            family: lent.map_or(CredentialFamilyV1::GitHttps, |lent| lent.family()),
            usage,
            host: name,
            method: &head.method,
            target: &head.target,
            body,
            credential: lent.is_some(),
        };
        http_effect::credential_governed(&session.context, &request)
    };
    if early == Some(Use::Held) {
        return held(box_tls, classify(Use::Held, &[]).id);
    }
    let announced = match head.has_body() {
        Ok(announced) => announced,
        Err(refusal) => return deny(box_tls, 400, refusal),
    };
    // A read sends nothing up. On the git rule, lent or not, and on a lent
    // package registry a GET or HEAD that announces a body is refused before
    // the box is told to send it.
    let read = ["GET", "HEAD"]
        .iter()
        .any(|method| head.method.eq_ignore_ascii_case(method));
    let screened = matches!(request.route, Route::Screened(_));
    if announced && read && early.is_some() && !screened {
        return deny(box_tls, 403, Refusal::WebReadBody);
    }
    if announced && expects_continue(head) && continue_box(box_tls).is_err() {
        return audit::refusal_event(&session.id, Refusal::BadRequest, Some(destination));
    }
    let body = match read_body(head, announced, rest, box_tls) {
        Ok(body) => body,
        Err(refusal) => return deny(box_tls, 400, refusal),
    };
    match body_carries(credentials.known(), head, &body) {
        Ok(false) => {}
        Ok(true) => return deny(box_tls, 403, Refusal::KnownSecret),
        Err(refusal) => return deny(box_tls, 403, refusal),
    }
    if screened {
        return crate::lend_screened::send(box_tls, request, &body);
    }
    // The API family decides on the whole request; its client credential
    // headers never leave, lent or not, so the box's placeholder never does.
    let (usage, learning, api) = match early {
        Some(usage) => (usage, None, false),
        None if lent.is_some_and(|lent| lent.family() == CredentialFamilyV1::CloudCli) => (
            crate::cloud_lend::verdict(head, &destination.host, &body),
            None,
            true,
        ),
        None if lent.is_some_and(|lent| lent.family() == CredentialFamilyV1::ClusterApi) => {
            (crate::cluster_lend::verdict(head, &body), None, true)
        }
        None => {
            let scope = credentials
                .scope()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let verdict = code_host_lend::verdict(&scope, &head.method, &head.target, &body);
            (verdict.usage, verdict.learning, true)
        }
    };
    let effect = classify(usage, &body);
    let family = lent.map_or(CredentialFamilyV1::GitHttps, |lent| lent.family());
    if usage == Use::Held {
        return held(box_tls, effect.id);
    }
    let released = (!effect.passes())
        .then(|| effect_release::http_released(session, request.name, head, family, effect, &body))
        .flatten();
    let answered = released.is_some();
    // Told whether the request may have reached the host: an Allow once
    // answer spent on one that never left is put back.
    let settle = |sent: bool| released.iter().for_each(|r| r.settle(session, sent));
    if !effect.passes() && !answered {
        return held(box_tls, effect.id);
    }
    // A repository remote is trusted with a git fetch and no more, lent or
    // not: any other request the catalog lets pass still meets the web-read
    // rule an unknown host would. One no rule names was held above, and one a
    // saved answer released was reviewed as it stands.
    let web = early == Some(Use::Pass)
        && !answered
        && effect.id != "git.fetch.pinned"
        && lent.is_none_or(|lent| lent.family() == CredentialFamilyV1::GitHttps);
    if web {
        if let Err(refusal) = terminate::admit_pinned_read(session, head, request.name) {
            return deny(box_tls, 403, refusal);
        }
    }
    // A large-file download batch with nothing lent is a POST the web-read
    // rule would refuse, so it pays the web-read budget for what it sends
    // and keeps the web-read response bound. One refused never left.
    let batch = early == Some(Use::Pass) && effect.id == "git.fetch.pinned";
    if batch {
        let sent = (head.size + body.len() + request.name.len()) as u64;
        if let Err(refusal) = session.budget().charge(sent) {
            settle(false);
            return deny(box_tls, 403, refusal);
        }
    }
    // A git fetch of a repository the workspace's remotes do not name goes
    // on with no credential, as a public read.
    let host = terminate::host_header(destination, 443);
    let cloud = lent.filter(|lent| lent.family() == CredentialFamilyV1::CloudCli);
    // A cloud request is signed again for the request the broker sends.
    let signed = cloud
        .filter(|_| usage == Use::Lend)
        .and_then(|lent| crate::cloud_lend::sign(lent, head, &host, &body));
    let authorization = match &signed {
        Some(signed) => Some(signed.authorization.clone()),
        None => lent
            .filter(|lent| usage == Use::Lend && lent.covers(&head.target) && cloud.is_none())
            .filter(|lent| lent.has_header())
            .map(|lent| lent.authorization()),
    };
    let length = (announced || !body.is_empty()).then_some(body.len());
    let outgoing = lent_head(
        head,
        &Outgoing {
            host: &host,
            authorization: authorization.as_deref().map(String::as_str),
            length,
            // Answers bind no credential header: a released request sends none of the box's.
            strip_credentials: answered
                || (!exchanged
                    && (authorization.is_some()
                        || api
                        || lent.is_none_or(|lent| placeholder(lent.family())))),
            identity: learning.is_some() || exchanged,
            exchange: exchanged.then_some((exchanges, &destination.host)),
            signing: cloud.is_some(),
            added: signed
                .as_ref()
                .map_or(&[][..], |signed| signed.headers.as_slice()),
        },
    );
    // A cluster's server is verified against its own authority, and sees
    // the client certificate when that is the credential.
    let cluster = credentials
        .cluster()
        .filter(|_| lent.is_some_and(|lent| lent.family() == CredentialFamilyV1::ClusterApi));
    let connected = match cluster {
        Some(cluster) => terminate::upstream_with(request, cluster.upstream()),
        None => terminate::upstream(request),
    };
    let mut upstream = match connected {
        Ok(upstream) => upstream,
        Err(refusal) => {
            settle(false);
            return deny(box_tls, 502, refusal);
        }
    };
    let written = upstream
        .tls
        .write_all(&outgoing)
        .and_then(|()| upstream.tls.write_all(&body))
        .and_then(|()| upstream.tls.flush());
    settle(true);
    if written.is_err() {
        return deny(box_tls, 502, Refusal::Upstream);
    }
    drop(outgoing);
    // A response to a request the broker lent a credential to, or reads to
    // learn from, is screened as it streams (`response_screen.rs`). A
    // screen that stops the copy has already sent the box part of the
    // response, so no second status is written; the audit records the stop.
    let learn = |learning: &code_host_lend::Learning, body: &[u8]| {
        let mut scope = credentials
            .scope()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        code_host_lend::learn(&mut scope, learning, body);
    };
    let framed = response_frame::response(&mut upstream.tls, head);
    let screened = authorization.is_some() || exchanged;
    let (received, stopped) = if screened || learning.is_some() {
        let learned = learning.map(|learning| move |body: &[u8]| learn(&learning, body));
        let known = credentials.known();
        match response_screen::relay(framed, box_tls, known, screened, learned) {
            Ok(copied) => copied,
            Err(refusal) => return deny(box_tls, 502, refusal),
        }
    } else {
        // A web read keeps the web-read bound; a family's own pass does not.
        let limit = if web || batch {
            request.shared.config.max_web_read_response
        } else {
            u64::MAX
        };
        (copy_bounded(&mut { framed }, box_tls, limit).0, false)
    };
    Event {
        sent: (head.size + body.len()) as u64,
        received,
        effect: Some(effect.id),
        refusal: stopped
            .then(|| Refusal::KnownSecret.code())
            .or(upstream.through.refusal),
        ..upstream.through
    }
}

/// A family whose box holds a placeholder: its credential headers never
/// leave, lent or not.
fn placeholder(family: CredentialFamilyV1) -> bool {
    family != CredentialFamilyV1::GitHttps
}

pub(crate) fn expects_continue(head: &Head) -> bool {
    head.values("expect")
        .any(|value| value.eq_ignore_ascii_case("100-continue"))
}

pub(crate) fn continue_box(box_tls: &mut BoxTls) -> io::Result<()> {
    box_tls.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    box_tls.flush()
}

/// What the broker changes in the head it sends upstream.
pub(crate) struct Outgoing<'a> {
    pub(crate) host: &'a str,
    /// The broker's own `Authorization`, on a lent request.
    pub(crate) authorization: Option<&'a str>,
    /// The length of the body the broker read and sends.
    pub(crate) length: Option<usize>,
    /// Remove every credential header the box sent.
    pub(crate) strip_credentials: bool,
    /// Ask for an unencoded response, which the broker reads to learn from.
    pub(crate) identity: bool,
    /// Remove the signing headers the box sent: the broker signs again.
    pub(crate) signing: bool,
    /// Headers the broker's own signature covers.
    pub(crate) added: &'a [(&'static str, String)],
    /// The session's placeholders and the host they are exchanged at, on a
    /// request to a host the gate binds a workspace secret to.
    pub(crate) exchange: Option<(&'a Exchanges, &'a Host)>,
}

/// The head sent upstream: the box's end-to-end headers less its framing,
/// and when asked less its credentials, with the broker's `Authorization`
/// and a `Content-Length` for the body it read.
pub(crate) fn lent_head(head: &Head, outgoing: &Outgoing<'_>) -> Zeroizing<Vec<u8>> {
    let Outgoing {
        host,
        authorization,
        length,
        strip_credentials,
        identity,
        signing,
        added,
        exchange,
    } = *outgoing;
    // The response is read to learn from, or screened as it streams back to
    // a lent request; both need it uncompressed.
    let identity = identity || authorization.is_some();
    let mut out = Zeroizing::new(format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\n",
        head.method, head.target
    ));
    for (name, value) in head.forwarded_headers() {
        let lower = name.to_ascii_lowercase();
        let credential = strip_credentials
            && (CREDENTIAL_HEADERS.contains(&lower.as_str()) || code_host::drops_header(&lower));
        let encoding = identity && lower == "accept-encoding";
        let signature = signing && crate::cloud_lend::drops_header(&lower);
        if REFRAMED.contains(&lower.as_str()) || credential || encoding || signature {
            continue;
        }
        out.push_str(&name);
        out.push_str(": ");
        match exchange {
            Some((exchanges, host)) => out.push_str(&exchanges.swapped(host, &value)),
            None => out.push_str(&value),
        }
        out.push_str("\r\n");
    }
    if let Some(authorization) = authorization {
        out.push_str("Authorization: ");
        out.push_str(authorization);
        out.push_str("\r\n");
    }
    for (name, value) in added {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    if identity {
        out.push_str("Accept-Encoding: identity\r\n");
    }
    if let Some(length) = length {
        out.push_str(&format!("Content-Length: {length}\r\n"));
    }
    out.push_str("\r\n");
    Zeroizing::new(std::mem::take(&mut *out).into_bytes())
}

/// The body the head announces, de-chunked. `rest` holds the bytes already
/// read past the head.
pub(crate) fn read_body(
    head: &Head,
    announced: bool,
    rest: &[u8],
    reader: &mut impl Read,
) -> Result<Vec<u8>, Refusal> {
    read_body_within(head, announced, rest, reader, MAX_BODY)
}

/// [`read_body`] with its own bound.
pub(crate) fn read_body_within(
    head: &Head,
    announced: bool,
    rest: &[u8],
    reader: &mut impl Read,
    max: usize,
) -> Result<Vec<u8>, Refusal> {
    if !announced {
        return Ok(Vec::new());
    }
    let mut source = BufReader::new(io::Cursor::new(rest).chain(reader));
    let encodings: Vec<String> = tokens(head, "transfer-encoding");
    match encodings.as_slice() {
        [] => {
            let text = head.single("content-length")?.ok_or(Refusal::BadRequest)?;
            let length: usize = text.parse().map_err(|_| Refusal::BadRequest)?;
            if length > max {
                return Err(Refusal::RequestBody);
            }
            let mut body = vec![0u8; length];
            source
                .read_exact(&mut body)
                .map_err(|_| Refusal::BadRequest)?;
            Ok(body)
        }
        [only] if only == "chunked" => de_chunk_within(&mut source, max),
        _ => Err(Refusal::RequestBody),
    }
}

fn tokens(head: &Head, name: &str) -> Vec<String> {
    head.values(name)
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

pub(crate) fn de_chunk(reader: &mut impl BufRead) -> Result<Vec<u8>, Refusal> {
    de_chunk_within(reader, MAX_BODY)
}

fn de_chunk_within(reader: &mut impl BufRead, max: usize) -> Result<Vec<u8>, Refusal> {
    let mut body = Vec::new();
    // Wire bytes read so far, checked before each read.
    let mut wire = 0usize;
    let mut spend = |bytes: usize| -> Result<(), Refusal> {
        wire += bytes;
        if wire > MAX_CHUNKED_WIRE {
            Err(Refusal::RequestBody)
        } else {
            Ok(())
        }
    };
    loop {
        let line = read_line(reader)?;
        spend(line.len() + 2)?;
        let size = line.split(';').next().unwrap_or_default().trim();
        if size.is_empty() || size.len() > 8 || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Refusal::BadRequest);
        }
        let size = usize::from_str_radix(size, 16).map_err(|_| Refusal::BadRequest)?;
        if size == 0 {
            for _ in 0..MAX_TRAILERS {
                let trailer = read_line(reader)?;
                spend(trailer.len() + 2)?;
                if trailer.is_empty() {
                    return Ok(body);
                }
            }
            return Err(Refusal::BadRequest);
        }
        if body.len() + size > max {
            return Err(Refusal::RequestBody);
        }
        spend(size + 2)?;
        let start = body.len();
        body.resize(start + size, 0);
        reader
            .read_exact(&mut body[start..])
            .map_err(|_| Refusal::BadRequest)?;
        let mut end = [0u8; 2];
        reader
            .read_exact(&mut end)
            .map_err(|_| Refusal::BadRequest)?;
        if &end != b"\r\n" {
            return Err(Refusal::BadRequest);
        }
    }
}

fn read_line(reader: &mut impl BufRead) -> Result<String, Refusal> {
    let mut line = Vec::new();
    reader
        .take(MAX_LINE as u64 + 2)
        .read_until(b'\n', &mut line)
        .map_err(|_| Refusal::BadRequest)?;
    let text = line.strip_suffix(b"\r\n").ok_or(Refusal::BadRequest)?;
    String::from_utf8(text.to_vec()).map_err(|_| Refusal::BadRequest)
}

/// Whether the body carries a lent value. A compressed body is read through
/// its decoder; an encoding the filter cannot read is refused.
pub(crate) fn body_carries(
    known: &KnownSecrets,
    head: &Head,
    body: &[u8],
) -> Result<bool, Refusal> {
    if known.is_empty() || body.is_empty() {
        return Ok(false);
    }
    let encodings = tokens(head, "content-encoding");
    let names: Vec<&str> = encodings.iter().map(String::as_str).collect();
    // The raw bytes are read first, whatever the encoding claims.
    if known.found_in(body) {
        return Ok(true);
    }
    match names.as_slice() {
        [] | ["identity"] => Ok(false),
        ["gzip"] | ["x-gzip"] => {
            // Every gzip member, not only the first: a value hidden in a
            // later member is still read.
            let mut decoder = flate2::read::MultiGzDecoder::new(body);
            known
                .found_in_stream(&mut decoder, MAX_DECODED)
                .ok_or(Refusal::RequestBody)
        }
        _ => Err(Refusal::RequestBody),
    }
}

#[cfg(test)]
#[path = "lend_tests.rs"]
mod tests;
