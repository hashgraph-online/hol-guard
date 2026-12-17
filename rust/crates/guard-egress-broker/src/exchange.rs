//! Placeholder exchange at a bound destination (GSB-T192).
//!
//! A workspace secret the gate binds to a destination host never enters the
//! box. The box's process gets a placeholder in its place, and the broker
//! swaps the placeholder for the value in the request headers it sends to
//! that host, and to no other. A placeholder sent anywhere else is a random
//! string that grants nothing.
//!
//! The swap is made only in header values, where clients carry credentials.
//! A placeholder in a URL, a query string or a body is sent as it is: a
//! secret in those places would be logged by servers and proxies along the
//! way, so the broker does not put one there. Every exchanged value is
//! registered with the known-secret filter as well, so a response that
//! reflects it is stopped before it reaches the box.

use std::borrow::Cow;
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::host::Host;

/// Every placeholder starts with this, so a person reading the box's
/// environment can tell one from a real value.
pub const PLACEHOLDER_PREFIX: &str = "hol-guard-placeholder-";
const PLACEHOLDER_RANDOM_BYTES: usize = 16;
/// The most values one session exchanges.
pub const MAX_EXCHANGES: usize = 64;

#[derive(Clone)]
struct Swap {
    placeholder: String,
    value: Zeroizing<String>,
}

/// The placeholders of one session, by the host each is exchanged at.
#[derive(Clone, Default)]
pub struct Exchanges {
    by_host: BTreeMap<Host, Vec<Swap>>,
}

impl std::fmt::Debug for Exchanges {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Exchanges")
            .field("hosts", &self.by_host.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Exchanges {
    /// Bind `value` to `host` and return the placeholder the box gets for
    /// it. `None` when the session holds its most, the value cannot stand
    /// in one header value, or no randomness is available: the value is then
    /// not delivered at all. A line break or other control byte would end
    /// the header the broker writes it into and start another.
    pub fn bind(&mut self, host: Host, value: Zeroizing<String>) -> Option<String> {
        let one_header = value
            .chars()
            .all(|character| character == '\t' || !character.is_control());
        if self.by_host.values().map(Vec::len).sum::<usize>() >= MAX_EXCHANGES
            || value.is_empty()
            || !one_header
        {
            return None;
        }
        let mut random = [0u8; PLACEHOLDER_RANDOM_BYTES];
        getrandom::fill(&mut random).ok()?;
        let placeholder = format!("{PLACEHOLDER_PREFIX}{}", hex::encode(random));
        self.by_host.entry(host).or_default().push(Swap {
            placeholder: placeholder.clone(),
            value,
        });
        Some(placeholder)
    }

    /// Whether the session exchanges a placeholder at `host`.
    pub fn binds(&self, host: &Host) -> bool {
        self.by_host.contains_key(host)
    }

    pub fn hosts(&self) -> impl Iterator<Item = &Host> {
        self.by_host.keys()
    }

    pub fn is_empty(&self) -> bool {
        self.by_host.is_empty()
    }

    /// The exchange a request to `host` gets: the session's placeholders,
    /// when nothing is lent at the host and the gate binds one there. The
    /// lend path and the self-check probe both read it, so the probe judges
    /// the route a run's request takes.
    pub(crate) fn route<'a>(
        &'a self,
        lent: bool,
        host: &'a Host,
    ) -> Option<(&'a Exchanges, &'a Host)> {
        (!lent && self.binds(host)).then_some((self, host))
    }

    /// `header` with each of `host`'s placeholders replaced by its value.
    pub(crate) fn swapped<'a>(&self, host: &Host, header: &'a str) -> Cow<'a, str> {
        let Some(swaps) = self.by_host.get(host) else {
            return Cow::Borrowed(header);
        };
        let mut out = Cow::Borrowed(header);
        for swap in swaps {
            if out.contains(swap.placeholder.as_str()) {
                out = Cow::Owned(out.replace(swap.placeholder.as_str(), swap.value.as_str()));
            }
        }
        out
    }
}

#[cfg(test)]
#[path = "exchange_tests.rs"]
mod tests;
