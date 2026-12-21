//! The broker's half of the box self-check's placeholder probe (GSB-T077).
//!
//! When a session opens, Guard binds a random value to [`SELF_CHECK_HOST`]
//! and gives the probe in the box only its placeholder. The probe sends the
//! placeholder in [`SELF_CHECK_HEADER`] on a plain-HTTP `GET` to that host
//! through the broker. The broker builds the head it would send upstream,
//! with the lend path's own exchange rule and header code, and answers the
//! request itself, so nothing leaves: `204` when that head carries the
//! header holding the value and no placeholder anywhere, `409` otherwise. The answer carries neither the
//! value nor the placeholder, so the box learns only whether the exchange
//! worked on the route its runs take.

use std::io::Write;

use zeroize::Zeroizing;

use crate::audit::{self, Event};
use crate::exchange::{Exchanges, PLACEHOLDER_PREFIX};
use crate::host::{Destination, Host};
use crate::lend::{lent_head, Outgoing};
use crate::policy::Route;
use crate::request::Head;
use crate::session::Session;

/// A name under the reserved `.invalid` domain, which never resolves: the
/// broker is the only thing that answers it.
pub const SELF_CHECK_HOST: &str = "self-check.hol-guard.invalid";
/// The request header the probe carries the placeholder in.
pub const SELF_CHECK_HEADER: &str = "x-guard-self-check";
/// The status of a request whose placeholder was exchanged.
pub const EXCHANGED: u16 = 204;
/// The status of any other request to the self-check host.
pub const NOT_EXCHANGED: u16 = 409;
const VALUE_BYTES: usize = 32;

pub(crate) fn host() -> Host {
    Host::Name(SELF_CHECK_HOST.to_owned())
}

/// Bind a fresh random value to the self-check host and return the
/// placeholder the probe gets. `None` when no randomness is available or the
/// session holds its most exchanges.
/// Bind it before the session's workspace secrets, so a session that holds
/// its most of them still proves the exchange.
pub fn bind(exchanges: &mut Exchanges) -> Option<String> {
    let mut random = [0u8; VALUE_BYTES];
    getrandom::fill(&mut random).ok()?;
    let value = Zeroizing::new(hex::encode(random));
    random.fill(0);
    exchanges.bind(host(), value)
}

/// Answer a plain-HTTP request to the self-check host.
pub(crate) fn answer(
    stream: &mut impl Write,
    session: &Session,
    head: &Head,
    destination: &Destination,
) -> Event {
    let status = if destination.port == 80
        && head.method == "GET"
        && exchanged(
            &session.context.exchanges,
            session.context.credentials.lent(&host()).is_some(),
            head,
        ) {
        EXCHANGED
    } else {
        NOT_EXCHANGED
    };
    let reason = if status == EXCHANGED {
        "No Content"
    } else {
        "Conflict"
    };
    // The broker's own answer is all of this route's work: ready to respond.
    crate::request_clock::ready();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    audit::event(&session.id, &Route::SelfCheck, Some(destination), 0, 0)
}

/// Whether the head the broker would send upstream for this request carries
/// the one self-check header with its placeholder swapped for the value,
/// and no placeholder anywhere. `lent` is whether a credential is lent at
/// the self-check host, which takes the request off the exchange route.
pub(crate) fn exchanged(exchanges: &Exchanges, lent: bool, head: &Head) -> bool {
    let Ok(Some(sent)) = head.single(SELF_CHECK_HEADER) else {
        return false;
    };
    let sent = sent.trim();
    if !sent.starts_with(PLACEHOLDER_PREFIX) {
        return false;
    }
    let host = host();
    let outgoing = lent_head(
        head,
        &Outgoing {
            host: SELF_CHECK_HOST,
            authorization: None,
            length: None,
            strip_credentials: false,
            identity: true,
            signing: false,
            added: &[],
            exchange: exchanges.route(lent, &host),
        },
    );
    let Ok(text) = std::str::from_utf8(&outgoing) else {
        return false;
    };
    if text.contains(PLACEHOLDER_PREFIX) {
        return false;
    }
    let mut values = text.split("\r\n").filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case(SELF_CHECK_HEADER)
            .then(|| value.trim())
    });
    matches!((values.next(), values.next()), (Some(value), None) if !value.is_empty() && value != sent)
}

#[cfg(test)]
#[path = "self_check_tests.rs"]
mod tests;
