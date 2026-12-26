//! Downloads from a mediated package registry (GSB-T180).
//!
//! The broker admits a `GET` or `HEAD` and makes it upstream. Metadata, an
//! index page or a package document, is handed on as it arrives. An
//! artifact (a path that names a package and version) is read whole first:
//! the broker hashes its body and asks the session's package knowledge
//! whether it may pass. A held or blocked artifact never reaches the box,
//! not even in part, so an install fails before any of its code is on disk.
//!
//! The artifact is asked for whole and with no content coding, so the bytes
//! hashed are the bytes a lockfile's integrity names. A response in a
//! coding the broker did not ask for, a partial or other non-200 success,
//! or one whose framing breaks or ends early, is refused. A path that looks
//! like a package archive but names none is refused too.
//!
//! A registry the project's own files name gets the web-read limits on top:
//! the same method, target and budget rules as a host the project does not
//! use.
//!
//! An artifact from a registry the broker lends a credential for is judged
//! the same way. The box's own credential headers never leave; the broker
//! adds the lent one where the registry rule lends it, and refuses an
//! artifact whose bytes repeat the lent secret.

use std::io::Write;

use time::OffsetDateTime;

use guard_contracts::CredentialFamilyV1;
use zeroize::Zeroizing;

use crate::audit::{self, Event};
use crate::credential::Use;
use crate::lend::Request;
use crate::pins::PinSource;
use crate::policy::{Refusal, Route};
use crate::registry_lend::registry_use;
use crate::registry_verdict::{
    archive_like, npm_artifact, python_artifact, Artifact, Blocked, Decision, Hold, HoldReason,
    Integrity,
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
        name,
        route,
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
    // A registry the broker lends a credential for. Its other requests go
    // through the credential route with no web-read rule, so its downloads
    // keep that.
    let lent = session
        .context
        .credentials
        .lent(&destination.host)
        .filter(|lent| lent.family() == CredentialFamilyV1::PackageRegistry);
    // A registry only the project names, and a repository remote that is
    // also a registry, keep the web-read limits on what goes up to them.
    if lent.is_none()
        && matches!(
            route,
            Route::Registry(PinSource::ProjectRegistry) | Route::Credential(_)
        )
    {
        if let Err(refusal) = crate::terminate::admit_web_read(session, head, name, &head.target) {
            return deny(box_tls, 403, refusal);
        }
    }
    let named = artifact(&head.target);
    if named.is_none() && archive_like(&head.target) {
        return deny(box_tls, 403, Refusal::PackageHeld);
    }
    let mut upstream = match upstream(request) {
        Ok(upstream) => upstream,
        Err(refusal) => return deny(box_tls, 502, refusal),
    };
    let exchanges = &session.context.exchanges;
    let exchange = exchange_at(exchanges, destination).filter(|_| lent.is_none());
    let authorization = lent
        .filter(|lent| {
            registry_use(&head.method, &head.target, lent.prefix()) == Use::Lend
                && lent.covers(&head.target)
                && lent.has_header()
        })
        .map(|lent| lent.authorization());
    let outgoing = match lent {
        Some(_) => lent_outgoing_head(
            head,
            &host_header(destination, 443),
            named.is_some(),
            authorization.as_deref().map(String::as_str),
        ),
        None => Zeroizing::new(outgoing_head(
            head,
            &host_header(destination, 443),
            named.is_some(),
            exchange,
        )),
    };
    // What a lent request's answer is screened for: the registry must not
    // hand the box the secret it was sent.
    let screened = exchange.is_some() || authorization.is_some();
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
    // A request that carried an exchanged value has its answer screened for
    // that value, as the bound-host route does: a registry that repeats it
    // would hand the box the real secret.
    let known = session.context.credentials.known();
    let Some(artifact) = named else {
        let (received, stopped) = if exchange.is_some() {
            match crate::response_screen::relay(framed, box_tls, known, true, None::<fn(&[u8])>) {
                Ok(copied) => copied,
                Err(refusal) => return deny(box_tls, 502, refusal),
            }
        } else {
            let (received, _) = copy_bounded(&mut framed, box_tls, limit);
            drop(framed);
            (received, false)
        };
        return Event {
            sent: outgoing.len() as u64,
            received,
            refusal: stopped.then_some(Refusal::KnownSecret.code()),
            ..upstream.through
        };
    };
    let Some(read) = read_whole(&mut framed, limit) else {
        drop(framed);
        return deny(box_tls, 502, Refusal::Upstream);
    };
    drop(framed);
    if screened && known.found_in(&read.raw) {
        return deny(box_tls, 502, Refusal::KnownSecret);
    }
    let through = Event {
        sent: outgoing.len() as u64,
        ..upstream.through
    };
    // Only a whole served artifact is judged. Any other success (a 206
    // range, say) could carry part of one, and is refused. A redirect, a
    // miss or an error is answered with its status and no body, because
    // nothing judged what its body holds. A switch of protocols is refused.
    match read.status {
        None | Some(101) => return deny(box_tls, 502, Refusal::Upstream),
        Some(_) if head.method == "HEAD" => return hand_on(box_tls, &read.raw, through),
        Some(200) => {}
        Some(status) if (200..300).contains(&status) => {
            return deny(box_tls, 502, Refusal::Upstream);
        }
        Some(status) => {
            let answer = bodyless(status, read.location.as_deref());
            return hand_on(box_tls, &answer, through);
        }
    }
    if read.coded || !read.complete {
        return deny(box_tls, 502, Refusal::Upstream);
    }
    let integrity = Integrity::of(&read.body);
    let mut decision = packages.decide(name, &artifact, &integrity, OffsetDateTime::now_utc());
    // No pin, verdict or advisory speaks for this artifact. The public
    // registry's own package document may date it (GSR-T052), so ask it once
    // and decide again; what it cannot say stays held as unknown.
    if decision == Decision::Held(HoldReason::Unknown) && lent.is_none() {
        if packages.wants_age(name, &artifact) {
            let aged = crate::registry_age::lookup(request, &artifact, limit);
            packages.learn_age(artifact.clone(), aged);
        } else {
            // Another download of this artifact may be reading it now.
            packages.await_age(&artifact);
        }
        decision = packages.decide(name, &artifact, &integrity, OffsetDateTime::now_utc());
    }
    match decision {
        Decision::Pass => hand_on(box_tls, &read.raw, through),
        Decision::Held(reason) => {
            // A saved answer for these exact bytes releases them; otherwise
            // the person gets a review that names the package (GSB-T182).
            let now = OffsetDateTime::now_utc().unix_timestamp();
            let age = packages
                .published(name, &artifact, &integrity)
                .and_then(|published| u64::try_from(now.checked_sub(published)?).ok());
            let served = crate::package_effect::Served {
                registry: name,
                artifact: &artifact,
                integrity: &integrity.sha512,
                target: &head.target,
                body: &read.body,
            };
            // A session policy that denies the class is never released by a
            // saved answer.
            // A rule scoped to one artifact names the binding's target.
            let target = crate::package_effect::target_digest(name, &artifact, &integrity.sha512);
            let denied = target.is_none()
                || session.context.effect_policy.tier(
                    guard_contracts::EffectRegistry::built_in(),
                    crate::package_effect::CLASS,
                    guard_contracts::EffectTier::HeldCrossing,
                    target.as_ref().map(|target| target.as_str()),
                ) == guard_contracts::EffectTier::Denied;
            let effect = (!denied)
                .then(|| crate::package_effect::held(&session.id, &served, reason, age))
                .flatten();
            let releaser = session.context.release.as_deref();
            if let Some(effect) = effect.as_ref() {
                // Saved answers apply whatever the hold list says; only a new
                // review needs room in it.
                let may_ask = || packages.reserve_review(&artifact, &integrity.sha512);
                if crate::effect_release::check_gated(releaser, effect, may_ask).releases() {
                    let event = hand_on(box_tls, &read.raw, through);
                    if let Some(releaser) = releaser {
                        releaser.settled(effect, event.received > 0);
                    }
                    return Event {
                        effect: Some(crate::package_effect::CLASS),
                        ..event
                    };
                }
            }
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

/// A response with `status`, the redirect target when there is one, and no
/// body.
pub(crate) fn bodyless(status: u16, location: Option<&str>) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} Upstream\r\n");
    if let Some(location) = location.filter(|_| (300..400).contains(&status)) {
        out.push_str(&format!("Location: {location}\r\n"));
    }
    out.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
    out.into_bytes()
}

/// The request upstream, rebuilt from parsed parts. An artifact is asked
/// for whole and with no content coding: range and conditional-range
/// headers are dropped. A host the gate binds a workspace secret to gets
/// each placeholder exchanged, as the credential route does.
pub(crate) fn outgoing_head(
    head: &Head,
    host: &str,
    artifact: bool,
    exchange: Option<(&crate::exchange::Exchanges, &crate::Host)>,
) -> Vec<u8> {
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\n",
        head.method, head.target
    );
    for (name, value) in head.forwarded_headers() {
        if name.eq_ignore_ascii_case("host")
            || (artifact
                && ["accept-encoding", "range", "if-range"]
                    .iter()
                    .any(|dropped| name.eq_ignore_ascii_case(dropped)))
        {
            continue;
        }
        match exchange {
            Some((exchanges, bound)) => {
                out.push_str(&format!("{name}: {}\r\n", exchanges.swapped(bound, &value)))
            }
            None => out.push_str(&format!("{name}: {value}\r\n")),
        }
    }
    if artifact {
        out.push_str("Accept-Encoding: identity\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// One whole response: the bytes as received, the de-chunked body, the
/// final status, whether the final head names a content coding, and
/// whether it ended where its framing said.
pub(crate) struct Whole {
    pub raw: Vec<u8>,
    pub body: Vec<u8>,
    pub status: Option<u16>,
    pub coded: bool,
    pub complete: bool,
    pub location: Option<String>,
}

/// Read a response through the end its framing names, or through the head
/// alone when the final status is not 200. `None` when it outgrows `limit`,
/// the read fails, or its chunk framing breaks. The
/// status and coding are the ones the framing reader saw, so the head
/// judged is the head that framed the body.
pub(crate) fn read_whole<R: std::io::BufRead>(
    framed: &mut response_frame::Framed<R>,
    limit: u64,
) -> Option<Whole> {
    let mut raw = Vec::new();
    let mut body = Vec::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut cut = false;
    loop {
        let (count, part) = framed.read_part(&mut buffer).ok()?;
        if count == 0 {
            if part == Part::Payload {
                continue;
            }
            break;
        }
        let bytes = &buffer[..count];
        let payload = matches!(part, Part::Payload | Part::Unframed);
        // Only a 200 body is judged; any other is never handed on, so it is
        // not read, and a large redirect body cannot hide its `Location`.
        if payload && framed.final_status().is_some_and(|status| status != 200) {
            cut = true;
            break;
        }
        raw.extend_from_slice(bytes);
        if raw.len() as u64 > limit {
            return None;
        }
        if payload {
            body.extend_from_slice(bytes);
        }
    }
    if framed.broken() {
        return None;
    }
    Some(Whole {
        raw,
        body,
        status: framed.final_status(),
        coded: framed.coded(),
        complete: !cut && framed.complete(),
        location: framed.location().map(str::to_owned),
    })
}

/// The artifact request to a registry the broker lends a credential for:
/// as `outgoing_head` builds it, less the box's own `Authorization` and
/// `Cookie`, with the broker's `Authorization` when it lends one.
pub(crate) fn lent_outgoing_head(
    head: &Head,
    host: &str,
    artifact: bool,
    authorization: Option<&str>,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\n",
        head.method, head.target
    ));
    for (name, value) in head.forwarded_headers() {
        let dropped: &[&str] = if artifact {
            &[
                "host",
                "authorization",
                "cookie",
                "accept-encoding",
                "range",
                "if-range",
            ]
        } else {
            &["host", "authorization", "cookie"]
        };
        if dropped.iter().any(|drop| name.eq_ignore_ascii_case(drop)) {
            continue;
        }
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(authorization) = authorization {
        out.push_str("Authorization: ");
        out.push_str(authorization);
        out.push_str("\r\n");
    }
    if artifact {
        out.push_str("Accept-Encoding: identity\r\n");
    }
    out.push_str("\r\n");
    Zeroizing::new(std::mem::take(&mut *out).into_bytes())
}

/// The exchange for `destination`, when its host is bound. The real value
/// goes only to the registry's HTTPS port, the one the credential route
/// lends on; another port on the host gets none.
fn exchange_at<'a>(
    exchanges: &'a crate::exchange::Exchanges,
    destination: &'a crate::host::Destination,
) -> Option<(&'a crate::exchange::Exchanges, &'a crate::Host)> {
    (destination.port == 443 && exchanges.binds(&destination.host))
        .then_some((exchanges, &destination.host))
}

#[cfg(test)]
#[path = "registry_fetch_tests.rs"]
mod tests;
